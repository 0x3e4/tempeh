package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var redisPrefix = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// redisURL checks cluster.redis and puts the password from password_file
// into the URL.
func (c *Config) redisURL() error {
	r := &c.Cluster.Redis
	if r.URL == "" {
		return nil
	}
	if c.Cluster.Node == "" {
		return errors.New("cluster.redis needs cluster.node (or TEMPEH_NODE): a name per worker")
	}
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Hostname() == "" {
		return errors.New("cluster.redis.url must look like redis://[user:password@]host[:port][/db] or rediss://...")
	}
	if !redisPrefix.MatchString(r.Prefix) {
		return fmt.Errorf("cluster.redis.prefix %q: letters, digits, _, . and -", r.Prefix)
	}
	if r.Events < 1000 {
		return errors.New("cluster.redis.events must be at least 1000")
	}
	if r.PasswordFile != "" {
		if _, set := u.User.Password(); set {
			return errors.New("cluster.redis: the url has a password and password_file is set too")
		}
		data, err := os.ReadFile(r.PasswordFile)
		if err != nil {
			return fmt.Errorf("cluster.redis.password_file: %w", err)
		}
		pw := strings.TrimSpace(string(data))
		if u.User != nil && u.User.Username() != "" {
			u.User = url.UserPassword(u.User.Username(), pw)
		} else {
			u.User = url.User(pw) // a password without a user
		}
		r.URL = u.String()
	}
	return nil
}
