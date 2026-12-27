package SSH

import (
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func dialSSH(t *testing.T, addr string) *gossh.Client {
	t.Helper()
	cfg := &gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("x")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	var client *gossh.Client
	var err error
	for i := 0; i < 100; i++ { // the server starts asynchronously
		client, err = gossh.Dial("tcp", addr, cfg)
		if err == nil {
			t.Cleanup(func() { client.Close() })
			return client
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, err)
	return nil
}

// A command's responseDelayMs holds the reply back; commands without a delay
// answer immediately.
func TestSSH_CommandResponseDelay(t *testing.T) {
	addr := freeAddr(t)
	servConf := parser.EdgeviewServiceConfiguration{
		Address:                addr,
		Protocol:               "ssh",
		Description:            "test SSH",
		DeadlineTimeoutSeconds: 20,
		PasswordRegex:          ".*",
		ServerVersion:          "SSH-2.0-OpenSSH_9.6",
		Commands: []parser.Command{
			{Regex: regexp.MustCompile(`^slow$`), Handler: "slow-out", ResponseDelayMs: 700},
			{Regex: regexp.MustCompile(`^fast$`), Handler: "fast-out"},
		},
	}
	require.NoError(t, (&SSHStrategy{}).Init(servConf, &mockTracer{}))
	client := dialSSH(t, addr)

	run := func(cmd string) (string, time.Duration) {
		sess, err := client.NewSession()
		require.NoError(t, err)
		defer sess.Close()
		start := time.Now()
		out, err := sess.Output(cmd)
		require.NoError(t, err)
		return string(out), time.Since(start)
	}

	out, took := run("fast")
	assert.Equal(t, "fast-out\n", out)
	assert.Less(t, took, 500*time.Millisecond)

	out, took = run("slow")
	assert.Equal(t, "slow-out\n", out)
	assert.GreaterOrEqual(t, took, 700*time.Millisecond)
}
