package limiter

import (
	"fmt"
	"net/http"
	"time"

	ratelimit "github.com/AbePlays/go-rate-limiter-system-design/ratelimit"
	"github.com/redis/go-redis/v9"
)

// New builds the Redis-backed PolicySet matching the Stage 0 design decisions:
//   - register:    sliding window, 5/min per IP, fail-closed
//   - login_ip:    sliding window, 5/min per IP, fail-closed
//   - login_email: sliding window, 10/min per normalized email, fail-closed
//   - api:         token bucket, 60 burst / 1 per sec per user (or IP fallback), fail-closed
func New(client *redis.Client) (*ratelimit.PolicySet, error) {
	if client == nil {
		return nil, fmt.Errorf("limiter: nil redis client")
	}

	reg, err := ratelimit.NewRedisSlidingWindow(client, 5, time.Minute)
	if err != nil {
		return nil, err
	}
	loginIP, err := ratelimit.NewRedisSlidingWindow(client, 5, time.Minute)
	if err != nil {
		return nil, err
	}
	loginEmail, err := ratelimit.NewRedisSlidingWindow(client, 10, time.Minute)
	if err != nil {
		return nil, err
	}
	api, err := ratelimit.NewRedisTokenBucket(client, 60, 1)
	if err != nil {
		return nil, err
	}

	set := ratelimit.NewPolicySet(api)
	set.Add("register", reg)
	set.Add("login_ip", loginIP)
	set.Add("login_email", loginEmail)
	set.Add("api", api)

	return set, nil
}

// NewInMemory builds an in-memory PolicySet with the same rules for unit tests.
func NewInMemory() (*ratelimit.PolicySet, error) {
	reg, err := ratelimit.NewSlidingWindow(5, time.Minute)
	if err != nil {
		return nil, err
	}
	loginIP, err := ratelimit.NewSlidingWindow(5, time.Minute)
	if err != nil {
		return nil, err
	}
	loginEmail, err := ratelimit.NewSlidingWindow(10, time.Minute)
	if err != nil {
		return nil, err
	}
	api, err := ratelimit.NewTokenBucket(60, 1)
	if err != nil {
		return nil, err
	}

	set := ratelimit.NewPolicySet(api)
	set.Add("register", reg)
	set.Add("login_ip", loginIP)
	set.Add("login_email", loginEmail)
	set.Add("api", api)

	return set, nil
}

// IPKey returns the client IP using ratelimit.ClientIP.
func IPKey(r *http.Request) string {
	return ratelimit.ClientIP(r)
}
