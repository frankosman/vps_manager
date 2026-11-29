// Package mihomoapi — минимальный клиент external-controller mihomo (только чтение).
package mihomoapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Client struct {
	Port   int
	Secret string
	HTTP   *http.Client
}

type Delay struct {
	Delay int `json:"delay"` // миллисекунды; 0 — проверка не прошла
}

type Proxy struct {
	Type    string   `json:"type"`
	Now     string   `json:"now"` // для групп: выбранный участник
	All     []string `json:"all"`
	History []Delay  `json:"history"`
}

// LastDelay — задержка последней проверки; 0, если проверок не было или она не прошла.
func (p Proxy) LastDelay() int {
	if len(p.History) == 0 {
		return 0
	}
	return p.History[len(p.History)-1].Delay
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 3 * time.Second}
}

// Proxies — GET /proxies: все выходы и группы.
func (c *Client) Proxies(ctx context.Context) (map[string]Proxy, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/proxies", c.Port), nil)
	if err != nil {
		return nil, err
	}
	if c.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.Secret)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("controller ответил %d", resp.StatusCode)
	}
	var v struct {
		Proxies map[string]Proxy `json:"proxies"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, fmt.Errorf("ответ controller не разобран: %w", err)
	}
	return v.Proxies, nil
}

// Resolve идёт по группам (now) до конечного выхода.
func Resolve(proxies map[string]Proxy, name string) string {
	for i := 0; i < 8; i++ {
		p, ok := proxies[name]
		if !ok || p.Now == "" {
			return name
		}
		name = p.Now
	}
	return name
}
