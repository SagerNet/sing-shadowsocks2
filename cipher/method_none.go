package cipher

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-shadowsocks2/internal/shadowio"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const MethodNone = "none"

func init() {
	RegisterMethod([]string{MethodNone}, func(ctx context.Context, method string, options MethodOptions) (Method, error) {
		return &noneMethod{}, nil
	})
}

var _ Method = (*noneMethod)(nil)

type noneMethod struct{}

func (m *noneMethod) DialConn(conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	err := M.SocksaddrSerializer.WriteAddrPort(conn, destination)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (m *noneMethod) DialEarlyConn(conn net.Conn, destination M.Socksaddr) net.Conn {
	noneConn := &noneConn{
		ExtendedConn: bufio.NewExtendedConn(conn),
		destination:  destination,
	}
	if shadowio.HasWriteCloser(conn) {
		return &noneConnWithCloseWrite{noneConn}
	}
	return noneConn
}

func (m *noneMethod) DialPacketConn(conn net.Conn) N.NetPacketConn {
	extendedConn := bufio.NewExtendedConn(conn)
	return bufio.NewNetPacketConn(&nonePacketConn{extendedConn, extendedConn})
}

var (
	_ N.ExtendedConn       = (*noneConn)(nil)
	_ N.EarlyConn          = (*noneConn)(nil)
	_ N.FrontHeadroom      = (*noneConn)(nil)
	_ N.ReaderWithUpstream = (*noneConn)(nil)
	_ N.WriterWithUpstream = (*noneConn)(nil)
	_ common.WithUpstream  = (*noneConn)(nil)
	_ shadowio.WriteCloser = (*noneConnWithCloseWrite)(nil)
)

type noneConn struct {
	N.ExtendedConn
	destination    M.Socksaddr
	writeAccess    sync.Mutex
	requestWritten uint32
}

func (c *noneConn) writeRequest(p []byte) error {
	buffer := buf.NewSize(M.SocksaddrSerializer.AddrPortLen(c.destination) + len(p))
	defer buffer.Release()
	err := M.SocksaddrSerializer.WriteAddrPort(buffer, c.destination)
	if err != nil {
		return err
	}
	common.Must1(buffer.Write(p))
	_, err = c.ExtendedConn.Write(buffer.Bytes())
	if err != nil {
		return err
	}
	atomic.StoreUint32(&c.requestWritten, 1)
	return nil
}

func (c *noneConn) Write(p []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if atomic.LoadUint32(&c.requestWritten) == 0 {
		err = c.writeRequest(p)
		if err == nil {
			n = len(p)
		}
		return
	}
	return c.ExtendedConn.Write(p)
}

func (c *noneConn) WriteBuffer(buffer *buf.Buffer) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if atomic.LoadUint32(&c.requestWritten) == 0 {
		header := buf.With(buffer.ExtendHeader(M.SocksaddrSerializer.AddrPortLen(c.destination)))
		err := M.SocksaddrSerializer.WriteAddrPort(header, c.destination)
		if err != nil {
			buffer.Release()
			return err
		}
		err = c.ExtendedConn.WriteBuffer(buffer)
		if err != nil {
			return err
		}
		atomic.StoreUint32(&c.requestWritten, 1)
		return nil
	}
	return c.ExtendedConn.WriteBuffer(buffer)
}

func (c *noneConn) FrontHeadroom() int {
	if atomic.LoadUint32(&c.requestWritten) == 0 {
		return M.MaxSocksaddrLength
	}
	return 0
}

func (c *noneConn) NeedHandshake() bool {
	return atomic.LoadUint32(&c.requestWritten) == 0
}

func (c *noneConn) ReaderReplaceable() bool {
	return true
}

func (c *noneConn) WriterReplaceable() bool {
	return atomic.LoadUint32(&c.requestWritten) != 0
}

func (c *noneConn) Upstream() any {
	return c.ExtendedConn
}

type noneConnWithCloseWrite struct {
	*noneConn
}

func (c *noneConnWithCloseWrite) CloseWrite() error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if atomic.LoadUint32(&c.requestWritten) == 0 {
		err := c.writeRequest(nil)
		if err != nil {
			return err
		}
	}
	return shadowio.CloseWrite(c.ExtendedConn)
}

var (
	_ N.PacketConn        = (*nonePacketConn)(nil)
	_ N.FrontHeadroom     = (*nonePacketConn)(nil)
	_ common.WithUpstream = (*nonePacketConn)(nil)
)

type nonePacketConn struct {
	N.AbstractConn
	conn N.ExtendedConn
}

func (c *nonePacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	err = c.conn.ReadBuffer(buffer)
	if err != nil {
		return
	}
	return M.SocksaddrSerializer.ReadAddrPort(buffer)
}

func (c *nonePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	header := buf.With(buffer.ExtendHeader(M.SocksaddrSerializer.AddrPortLen(destination)))
	err := M.SocksaddrSerializer.WriteAddrPort(header, destination)
	if err != nil {
		return err
	}
	return c.conn.WriteBuffer(buffer)
}

func (c *nonePacketConn) FrontHeadroom() int {
	return M.MaxSocksaddrLength
}

func (c *nonePacketConn) Upstream() any {
	return c.conn
}
