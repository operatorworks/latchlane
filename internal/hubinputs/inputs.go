package hubinputs

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"

	"github.com/operatorworks/latchlane/internal/netpolicy"
	"github.com/operatorworks/latchlane/internal/overlay"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type Inputs struct {
	Name          string   `json:"name"`
	Region        string   `json:"region"`
	Size          string   `json:"size"`
	MaxMonthlyUSD int      `json:"max_monthly_usd"`
	AdminCIDRs    []string `json:"admin_cidrs"`
	SSHPublicKey  string   `json:"ssh_public_key"`
	OverlayCIDR   string   `json:"overlay_cidr"`
	AlertEmail    string   `json:"alert_email"`
}

func Defaults() Inputs {
	return Inputs{Region: "nyc3", Size: "s-1vcpu-2gb", MaxMonthlyUSD: 20, OverlayCIDR: overlay.Default}
}

// ReadFile accepts only regular public input files and never waits for a FIFO writer.
func ReadFile(path string) (Inputs, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return Inputs{}, errors.New("unable to read regular public IaC input file")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return Inputs{}, errors.New("unable to read regular public IaC input file")
	}
	return Decode(file)
}

func Decode(r io.Reader) (Inputs, error) {
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || len(data) > maxBytes {
		return Inputs{}, errors.New("invalid public IaC input JSON")
	}
	i := Defaults()
	var fields map[string]jsontext.Value
	if jsonv2.Unmarshal(data, &fields) != nil || fields == nil {
		return Inputs{}, errors.New("invalid public IaC input JSON")
	}
	for _, raw := range fields {
		if bytes.Equal(raw, []byte("null")) {
			return Inputs{}, errors.New("IaC inputs cannot be null")
		}
	}
	raw, err := jsonv2.Marshal(fields)
	if err != nil {
		return Inputs{}, err
	}
	if jsonv2.Unmarshal(raw, &i, jsonv2.RejectUnknownMembers(true)) != nil {
		return Inputs{}, errors.New("invalid public IaC input fields")
	}
	_, err = i.Validate()
	return i, err
}

var (
	namePattern  = regexp.MustCompile("^[a-z][a-z0-9-]{1,39}[a-z0-9]$")
	sizePattern  = regexp.MustCompile("^[a-z0-9]+(-[a-z0-9]+)*$")
	emailPattern = regexp.MustCompile(`^[A-Za-z0-9_+%-]+(\.[A-Za-z0-9_+%-]+)*@[A-Za-z0-9]+(-[A-Za-z0-9]+)*(\.[A-Za-z0-9]+(-[A-Za-z0-9]+)*)+$`)
)

func CanonicalKey(raw []byte) (string, error) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey(raw)
	line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if err != nil || len(options) != 0 || len(rest) != 0 || bytes.ContainsAny(line, "\r\n") || key.Type() != ssh.KeyAlgoED25519 || !bytes.HasPrefix(line, []byte("ssh-ed25519 ")) {
		return "", errors.New("provide a single OpenSSH Ed25519 public key without options")
	}
	return string(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(key), []byte("\n"))), nil
}

func (i Inputs) Validate() (netip.Prefix, error) {
	switch {
	case !namePattern.MatchString(i.Name):
		return netip.Prefix{}, errors.New("name must be a lowercase DNS label of 3 to 41 characters starting with a letter")
	case i.Region != "nyc1" && i.Region != "nyc2" && i.Region != "nyc3":
		return netip.Prefix{}, errors.New("region must be nyc1, nyc2 or nyc3")
	case len(i.Size) > 64 || !sizePattern.MatchString(i.Size):
		return netip.Prefix{}, errors.New("invalid size slug")
	case i.MaxMonthlyUSD < 1 || i.MaxMonthlyUSD > 1000:
		return netip.Prefix{}, errors.New("monthly budget must be an integer from 1 to 1000")
	case len(i.AdminCIDRs) < 1 || len(i.AdminCIDRs) > 32:
		return netip.Prefix{}, errors.New("provide 1 to 32 distinct administrative CIDRs")
	case len(i.AlertEmail) > 254 || i.AlertEmail != "" && !emailPattern.MatchString(i.AlertEmail):
		return netip.Prefix{}, errors.New("invalid alert email")
	}
	seen := make(map[string]bool)
	for _, cidr := range i.AdminCIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() || p.Bits() < 24 || p != p.Masked() || p.String() != cidr || netpolicy.DeniedAdmin(p) || seen[cidr] {
			return netip.Prefix{}, errors.New("administrative CIDRs must be distinct canonical public IPv4 /24 to /32")
		}
		seen[cidr] = true
	}
	if key, err := CanonicalKey([]byte(i.SSHPublicKey)); err != nil || key != i.SSHPublicKey {
		return netip.Prefix{}, errors.New("SSH key must be canonical OpenSSH Ed25519 public key text")
	}
	return overlay.Parse(i.OverlayCIDR)
}
