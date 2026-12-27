package TELNET

import (
	"bufio"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A command's responseDelayMs/jitterMs hold the reply back on the telnet
// session; commands without a delay answer immediately.
func TestTelnet_CommandResponseDelay(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	servConf := parser.EdgeviewServiceConfiguration{
		Address:                addr,
		Protocol:               "telnet",
		Description:            "test telnet",
		DeadlineTimeoutSeconds: 20,
		PasswordRegex:          ".*",
		ServerName:             "srv",
		Commands: []parser.Command{
			{Regex: regexp.MustCompile(`^slow$`), Handler: "slow-out", ResponseDelayMs: 500, JitterMs: 100},
			{Regex: regexp.MustCompile(`^fast$`), Handler: "fast-out"},
		},
	}
	require.NoError(t, (&TelnetStrategy{}).Init(servConf, &mockTracer{}))

	var conn net.Conn
	for i := 0; i < 100; i++ {
		conn, err = net.Dial("tcp", addr)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReader(conn)

	readUntil := func(marker string) string {
		var sb strings.Builder
		for !strings.Contains(sb.String(), marker) {
			b, err := r.ReadByte()
			require.NoError(t, err)
			sb.WriteByte(b)
		}
		return sb.String()
	}

	readUntil("login: ")
	_, _ = conn.Write([]byte("root\r\n"))
	readUntil("Password: ")
	_, _ = conn.Write([]byte("x\r\n"))
	readUntil("$ ")

	run := func(cmd string) (string, time.Duration) {
		start := time.Now()
		_, _ = conn.Write([]byte(cmd + "\r\n"))
		out := readUntil("$ ")
		return out, time.Since(start)
	}

	out, took := run("fast")
	assert.Contains(t, out, "fast-out")
	assert.Less(t, took, 400*time.Millisecond)

	out, took = run("slow")
	assert.Contains(t, out, "slow-out")
	assert.GreaterOrEqual(t, took, 500*time.Millisecond)
}
