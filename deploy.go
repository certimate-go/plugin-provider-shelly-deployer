package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type accessConfig struct {
	ServerURL string `json:"serverUrl"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Insecure  bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	Reboot *bool `json:"reboot"`
}

type digestSession struct {
	realm, nonce, opaque, cnonce string
	count                        uint32
}

type shellyAPI struct {
	*apiClient
	access accessConfig
	digest *digestSession
}

func deploy(ctx context.Context, access accessConfig, config deployConfig, cert, key string, logger *slog.Logger) error {
	client, err := newAPIClient(access.ServerURL, true, access.Insecure)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	if access.Username == "" {
		access.Username = "admin"
	}
	api := &shellyAPI{apiClient: client, access: access}
	if err := api.call(ctx, "Shelly.PutHTTPServerCert", map[string]string{"data": cert}); err != nil {
		return err
	}
	if err := api.call(ctx, "Shelly.PutHTTPServerKey", map[string]string{"data": key}); err != nil {
		return err
	}
	if config.Reboot != nil && !*config.Reboot {
		return nil
	}
	err = api.call(ctx, "Shelly.Reboot", nil)
	if errors.Is(err, io.EOF) {
		if logger != nil {
			logger.Warn("Shelly disconnected during reboot; the certificate and key uploads were confirmed")
		}
		return nil
	}
	return err
}

func (c *shellyAPI) call(ctx context.Context, method string, params map[string]string) error {
	payload, _ := json.Marshal(struct {
		ID     int               `json:"id"`
		Method string            `json:"method"`
		Params map[string]string `json:"params,omitempty"`
	}{1, method, params})
	const route = "/rpc"
	headers := http.Header{"Content-Type": {"application/json"}}
	response, err := c.post(ctx, route, payload, headers)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if response.status == http.StatusUnauthorized && c.access.Password != "" {
		challenge, stale, err := readDigestChallenge(response.header.Values("WWW-Authenticate"))
		if err != nil {
			return err
		}
		if c.digest != nil && !stale {
			return response.checkStatus(method)
		}
		c.digest = challenge
		response, err = c.post(ctx, route, payload, headers)
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
	}
	if err := response.checkStatus(method); err != nil {
		return err
	}
	var result struct {
		ID    int `json:"id"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(response.body, &result); err != nil || result.ID != 1 {
		return fmt.Errorf("%s returned an invalid RPC response", method)
	}
	if result.Error != nil {
		return fmt.Errorf("%s failed (RPC %d)", method, result.Error.Code)
	}
	if len(result.Result) == 0 {
		return fmt.Errorf("%s returned no RPC result", method)
	}
	return nil
}

func (c *shellyAPI) post(ctx context.Context, route string, payload []byte, headers http.Header) (apiResponse, error) {
	if d := c.digest; d != nil {
		d.count++
		nc := fmt.Sprintf("%08x", d.count)
		uri := strings.TrimRight(c.base.EscapedPath(), "/") + route
		ha1 := hashHex(strings.Join([]string{c.access.Username, d.realm, c.access.Password}, ":"))
		ha2 := hashHex("POST:" + uri)
		answer := hashHex(strings.Join([]string{ha1, d.nonce, nc, d.cnonce, "auth", ha2}, ":"))
		values := []string{
			"username=" + strconv.Quote(c.access.Username), "realm=" + strconv.Quote(d.realm),
			"nonce=" + strconv.Quote(d.nonce), "uri=" + strconv.Quote(uri), "algorithm=SHA-256",
			"cnonce=" + strconv.Quote(d.cnonce), "nc=" + nc, "qop=auth", "response=" + strconv.Quote(answer),
		}
		if d.opaque != "" {
			values = append(values, "opaque="+strconv.Quote(d.opaque))
		}
		headers.Set("Authorization", "Digest "+strings.Join(values, ", "))
	}
	return c.request(ctx, http.MethodPost, route, bytes.NewReader(payload), headers)
}

var digestAttribute = regexp.MustCompile(`(?i)(?:^|,)\s*(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))`)

func readDigestChallenge(headers []string) (*digestSession, bool, error) {
	for _, header := range headers {
		kind, attributes, ok := strings.Cut(header, " ")
		if !ok || !strings.EqualFold(kind, "Digest") {
			continue
		}
		values := make(map[string]string)
		for _, field := range digestAttribute.FindAllStringSubmatch(attributes, -1) {
			value := field[2]
			if value == "" {
				value = field[3]
			}
			values[strings.ToLower(field[1])] = value
		}
		qop := strings.Split(strings.ReplaceAll(values["qop"], " ", ""), ",")
		if !strings.EqualFold(values["algorithm"], "SHA-256") || !slices.Contains(qop, "auth") ||
			values["realm"] == "" || values["nonce"] == "" {
			continue
		}
		var cnonce [16]byte
		if _, err := rand.Read(cnonce[:]); err != nil {
			return nil, false, fmt.Errorf("could not initialize Shelly authentication")
		}
		session := &digestSession{realm: values["realm"], nonce: values["nonce"],
			opaque: values["opaque"], cnonce: hex.EncodeToString(cnonce[:])}
		return session, strings.EqualFold(values["stale"], "true"), nil
	}
	return nil, false, fmt.Errorf("Shelly did not present a supported SHA-256 digest challenge")
}

func hashHex(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
