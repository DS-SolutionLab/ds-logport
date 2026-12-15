package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"os"
	"strconv"
)

// Accept RFC 6587 octet counts as well as newline-delimited records.
func frames(data []byte, eof bool) (int, []byte, error) {
	if len(data) > 0 && data[0] >= '1' && data[0] <= '9' {
		i := bytes.IndexByte(data, ' ')
		if i > 0 && i <= 5 {
			n, err := strconv.Atoi(string(data[:i]))
			if err == nil && n > 0 && len(data) > i+1 && data[i+1] == '<' {
				if n > 65535 {
					return 0, nil, errors.New("oversize syslog frame")
				}
				if len(data) < i+1+n {
					if eof {
						return 0, nil, errors.New("incomplete frame")
					}
					return 0, nil, nil
				}
				return i + n + 1, data[i+1 : i+n+1], nil
			}
		}
	}
	return bufio.ScanLines(data, eof)
}
func extraTLS(serve func(net.Listener)) {
	addr := os.Getenv("SYSLOG_TLS_ADDR")
	if addr == "" {
		return
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("SYSLOG_CERT_FILE"), os.Getenv("SYSLOG_KEY_FILE"))
	if err != nil {
		log.Fatal(err)
	}
	listener, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		log.Fatal(err)
	}
	go serve(listener)
}
