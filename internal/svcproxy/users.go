package svcproxy

import (
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// Users maps callers to people: a Tailscale login, and the network relay's
// user IDs that are the same person. It's loaded from YAML:
//
//	users:
//	  alice@example.com:
//	    name: Alice
//	    relayUsers: ["01965028-e3d9-7023-ba57-7320ef6e4891"]
//	    groups: [owner]
//
// A caller resolves to the user whose key is their Tailscale login (a device
// they own) or whose relayUsers has their relay user ID (a relayed device).
type Users struct {
	byLogin map[string]*User
	byRelay map[string]*User
}

// User is one person.
type User struct {
	Login      string   `json:"-"` // the key
	Name       string   `json:"name,omitempty"`
	RelayUsers []string `json:"relayUsers,omitempty"`
	Groups     []string `json:"groups,omitempty"`
}

// ParseUsers parses a users file. A relay user ID listed under two users is
// an error, since it's what proves a relayed device belongs to someone.
func ParseUsers(b []byte) (*Users, error) {
	var f struct {
		Users map[string]*User `json:"users"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, err
	}
	u := &Users{byLogin: map[string]*User{}, byRelay: map[string]*User{}}
	for login, usr := range f.Users {
		if login == "" || strings.ContainsAny(login, ", ") {
			return nil, fmt.Errorf("user %q: invalid login", login)
		}
		if usr == nil {
			usr = &User{}
		}
		usr.Login = login
		for _, g := range usr.Groups {
			if g == "" || strings.ContainsAny(g, ", ") {
				return nil, fmt.Errorf("user %s: invalid group %q", login, g)
			}
		}
		for _, r := range usr.RelayUsers {
			if prev, ok := u.byRelay[r]; ok {
				return nil, fmt.Errorf("relay user %s listed under both %s and %s", r, prev.Login, login)
			}
			u.byRelay[r] = usr
		}
		u.byLogin[login] = usr
	}
	return u, nil
}

// lookup returns the user for a Tailscale login or relay user ID; either may
// be empty. A nil Users finds no one.
func (u *Users) lookup(login, relayUser string) *User {
	if u == nil {
		return nil
	}
	if login != "" {
		return u.byLogin[login]
	}
	if relayUser != "" {
		return u.byRelay[relayUser]
	}
	return nil
}
