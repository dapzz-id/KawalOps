package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"syscall/js"
	"time"

	"golang.org/x/crypto/ssh"
)

const frameLimit = 32 * 1024

type transport struct {
	ctx      context.Context
	cancel   context.CancelFunc
	send     js.Value
	incoming chan []byte
	pending  []byte
}

func (t *transport) Read(p []byte) (int, error) {
	if len(t.pending) == 0 {
		select {
		case <-t.ctx.Done():
			return 0, io.EOF
		case t.pending = <-t.incoming:
		}
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

func (t *transport) Write(p []byte) (int, error) {
	sent := 0
	for len(p) > 0 {
		size := min(len(p), frameLimit)
		if t.ctx.Err() != nil {
			return sent, io.ErrClosedPipe
		}
		chunk := js.Global().Get("Uint8Array").New(size)
		js.CopyBytesToJS(chunk, p[:size])
		if !t.send.Invoke(chunk).Truthy() {
			return sent, io.ErrClosedPipe
		}
		p = p[size:]
		sent += size
	}
	return sent, nil
}

type socketAddress struct{}

func (socketAddress) Network() string               { return "websocket" }
func (socketAddress) String() string                { return "ssh" }
func (t *transport) LocalAddr() net.Addr            { return socketAddress{} }
func (t *transport) RemoteAddr() net.Addr           { return socketAddress{} }
func (t *transport) Close() error                   { t.cancel(); return nil }
func (*transport) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (*transport) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (*transport) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

func signerFor(pkcs8 []byte, certText string) (ssh.Signer, error) {
	defer clear(pkcs8)
	raw, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	key, ok := raw.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("unexpected device key type")
	}
	// NewSignerFromKey takes the key by reference. Session lifecycle discards it
	// when the isolated browser worker is terminated.
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(certText))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid user certificate")
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, errors.New("invalid user certificate")
	}
	return ssh.NewCertSigner(cert, signer)
}

type terminalWriter struct{ events js.Value }

func (w terminalWriter) Write(p []byte) (int, error) {
	chunk := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(chunk, p)
	w.events.Invoke("output", chunk)
	return len(p), nil
}

type dimensions struct{ rows, cols int }

func run(options js.Value, conn *transport, input <-chan []byte, sizes <-chan dimensions, pkcs8 []byte) {
	defer conn.Close()
	events := options.Get("events")
	fail := func(code string) { events.Invoke("error", code) }
	signer, err := signerFor(pkcs8, options.Get("certificate").String())
	if err != nil {
		fail("certificate")
		return
	}
	pin := options.Get("hostKeyFingerprint").String()
	username := options.Get("username").String()
	if username == "" || strings.EqualFold(username, "root") || !strings.HasPrefix(pin, "SHA256:") {
		fail("profile")
		return
	}
	var pinMismatch bool
	cfg := &ssh.ClientConfig{
		User:              username,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != pin {
				pinMismatch = true
				return errors.New("SSH host key differs from the enrolled fingerprint")
			}
			return nil
		},
	}
	raw, chans, reqs, err := ssh.NewClientConn(conn, options.Get("host").String(), cfg)
	if err != nil {
		if pinMismatch {
			fail("host-key")
		} else {
			fail("handshake")
		}
		return
	}
	client := ssh.NewClient(raw, chans, reqs)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		fail("session")
		return
	}
	defer session.Close()
	writer := terminalWriter{events}
	session.Stdout = writer
	session.Stderr = writer
	stdin, err := session.StdinPipe()
	if err != nil {
		fail("session")
		return
	}
	rows, cols := options.Get("rows").Int(), options.Get("cols").Int()
	if err = session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		fail("terminal")
		return
	}
	if err = session.Shell(); err != nil {
		fail("terminal")
		return
	}
	events.Invoke("ready", js.Null())
	go func() {
		for {
			select {
			case <-conn.ctx.Done():
				return
			case value := <-input:
				if _, err := stdin.Write(value); err != nil {
					conn.Close()
					return
				}
			}
		}
	}()
	go func() {
		for {
			select {
			case <-conn.ctx.Done():
				return
			case size := <-sizes:
				if err := session.WindowChange(size.rows, size.cols); err != nil {
					conn.Close()
					return
				}
			}
		}
	}()
	_ = session.Wait()
	events.Invoke("closed", js.Null())
}

func readBytes(value js.Value, max int) []byte {
	size := value.Get("byteLength").Int()
	if size == 0 || size > max {
		return nil
	}
	data := make([]byte, size)
	js.CopyBytesToGo(data, value)
	return data
}

func main() {
	start := js.FuncOf(func(_ js.Value, args []js.Value) any {
		options := args[0]
		ctx, cancel := context.WithCancel(context.Background())
		conn := &transport{ctx: ctx, cancel: cancel, send: options.Get("send"), incoming: make(chan []byte, 32)}
		input := make(chan []byte, 32)
		sizes := make(chan dimensions, 1)
		receive := func(ch chan []byte) js.Func {
			return js.FuncOf(func(_ js.Value, args []js.Value) any {
				data := readBytes(args[0], frameLimit)
				if data == nil {
					conn.Close()
					return nil
				}
				select {
				case ch <- data:
				default:
					conn.Close()
				}
				return nil
			})
		}
		rows := js.FuncOf(func(_ js.Value, args []js.Value) any {
			size := dimensions{rows: args[0].Int(), cols: args[1].Int()}
			select {
			case <-sizes:
			default:
			}
			select {
			case sizes <- size:
			default:
			}
			return nil
		})
		stop := js.FuncOf(func(_ js.Value, _ []js.Value) any { conn.Close(); return nil })
		pkcs8 := readBytes(options.Get("pkcs8"), 128)
		go run(options, conn, input, sizes, pkcs8)
		return map[string]any{"receive": receive(conn.incoming), "input": receive(input), "resize": rows, "close": stop}
	})
	js.Global().Set("kawalopsSshStart", start)
	select {}
}
