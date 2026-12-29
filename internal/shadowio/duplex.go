package shadowio

import (
	"io"
	"net"

	N "github.com/sagernet/sing/common/network"
)

type WriteCloser interface {
	CloseWrite() error
}

func UnwrapWriteCloser(writer io.Writer) (WriteCloser, bool) {
	writer, _ = N.UnwrapCountWriter(writer, nil)
	writeCloser, isWriteCloser := N.UnwrapWriter(writer).(WriteCloser)
	return writeCloser, isWriteCloser
}

func HasWriteCloser(writer io.Writer) bool {
	writer, _ = N.UnwrapCountWriter(writer, nil)
	writer = N.UnwrapWriter(writer)
	if _, isWriteCloser := writer.(WriteCloser); isWriteCloser {
		return true
	}
	_, isReplaceableLater := writer.(N.WriterWithUpstream)
	return isReplaceableLater
}

func CloseWrite(conn net.Conn) error {
	if writeCloser, isWriteCloser := UnwrapWriteCloser(conn); isWriteCloser {
		return writeCloser.CloseWrite()
	}
	return conn.Close()
}
