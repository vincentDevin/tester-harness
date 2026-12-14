package mitm

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func BenchmarkParseClientHello(b *testing.B) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		cfg := &tls.Config{ServerName: "svc.example.test", NextProtos: []string{"h2", "http/1.1"}}
		_ = tls.Client(client, cfg).Handshake()
	}()

	var header [5]byte
	if _, err := io.ReadFull(server, header[:]); err != nil {
		b.Fatal(err)
	}
	record := make([]byte, len(header)+int(binary.BigEndian.Uint16(header[3:])))
	copy(record, header[:])
	if _, err := io.ReadFull(server, record[len(header):]); err != nil {
		b.Fatal(err)
	}
	_ = server.Close()

	var input bytes.Reader
	reader := bufio.NewReaderSize(&input, len(record))
	b.SetBytes(int64(len(record)))
	for b.Loop() {
		input.Reset(record)
		reader.Reset(&input)
		if _, err := helloOf(reader); err != nil {
			b.Fatal(err)
		}
	}
}
