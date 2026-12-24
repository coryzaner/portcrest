package main

import (
	"fmt"
	"net/url"
	"strings"
)

func enrollmentURL(raw string) (string, string, error) {
	x, err := url.Parse(raw)
	if err != nil || x.Scheme != "https" || x.Hostname() == "" || x.User != nil || x.RawQuery != "" || x.Fragment != "" || (x.Path != "" && x.Path != "/") {
		return "", "", fmt.Errorf("enter a valid HTTPS gateway origin, with no path or query")
	}
	x.Path = ""
	base := x.String()
	if x.Port() == "8444" {
		x.Host = strings.TrimSuffix(x.Host, ":8444") + ":8443"
	}
	return base, x.String(), nil
}
