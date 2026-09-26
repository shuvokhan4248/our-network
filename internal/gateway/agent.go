package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/shuvokhan4248/our-network/internal/transport"
)

const DefaultHeartbeatInterval = 30 * time.Second

var ErrInvalidConfig = errors.New("gateway configuration is invalid")

type Config struct {
	ServerAddress     string
	TLSConfig         *tls.Config
	HeartbeatInterval time.Duration
}

type Agent struct {
	config Config
}

func New(config Config) (*Agent, error) {
	if config.ServerAddress == "" || config.TLSConfig == nil || config.HeartbeatInterval <= 0 {
		return nil, ErrInvalidConfig
	}
	return &Agent{config: config}, nil
}

func (agent *Agent) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}

	session, err := transport.Dial(agent.config.ServerAddress, agent.config.TLSConfig)
	if err != nil {
		return fmt.Errorf("connect gateway to server: %w", err)
	}

	ticker := time.NewTicker(agent.config.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if err := session.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("close gateway session: %w", err)
			}
			return nil
		case <-ticker.C:
			if err := session.Heartbeat(); err != nil {
				_ = session.Close()
				return fmt.Errorf("gateway heartbeat: %w", err)
			}
		}
	}
}
