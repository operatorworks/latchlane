package hubinputs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"

	"github.com/operatorworks/latchlane/internal/netpolicy"
	"github.com/operatorworks/latchlane/internal/overlay"
	"golang.org/x/crypto/ssh"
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

func Decode(r io.Reader) (Inputs, error) {
	i := Defaults()
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if decoder.Decode(&fields) != nil || fields == nil || decoder.Decode(new(any)) != io.EOF {
		return Inputs{}, errors.New("invalid public IaC input JSON")
	}
	for _, raw := range fields {
		if bytes.Equal(raw, []byte("null")) {
			return Inputs{}, errors.New("IaC inputs cannot be null")
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return Inputs{}, err
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&i) != nil {
		return Inputs{}, errors.New("invalid public IaC input fields")
	}
	return i, i.Validate()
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

func (i Inputs) Validate() error {
	switch {
	case !namePattern.MatchString(i.Name):
		return errors.New("name must be a lowercase DNS label of 3 to 41 characters starting with a letter")
	case i.Region != "nyc1" && i.Region != "nyc2" && i.Region != "nyc3":
		return errors.New("region must be nyc1, nyc2 or nyc3")
	case len(i.Size) > 64 || !sizePattern.MatchString(i.Size):
		return errors.New("invalid size slug")
	case i.MaxMonthlyUSD < 1 || i.MaxMonthlyUSD > 1000:
		return errors.New("monthly budget must be an integer from 1 to 1000")
	case len(i.AdminCIDRs) < 1 || len(i.AdminCIDRs) > 32:
		return errors.New("provide 1 to 32 distinct administrative CIDRs")
	case len(i.AlertEmail) > 254 || i.AlertEmail != "" && !emailPattern.MatchString(i.AlertEmail):
		return errors.New("invalid alert email")
	}
	seen := make(map[string]bool)
	for _, cidr := range i.AdminCIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() || p.Bits() < 24 || p != p.Masked() || p.String() != cidr || netpolicy.Denied("admin", p) || seen[cidr] {
			return errors.New("administrative CIDRs must be distinct canonical public IPv4 /24 to /32")
		}
		seen[cidr] = true
	}
	if key, err := CanonicalKey([]byte(i.SSHPublicKey)); err != nil || key != i.SSHPublicKey {
		return errors.New("SSH key must be canonical OpenSSH Ed25519 public key text")
	}
	_, err := overlay.Parse(i.OverlayCIDR)
	return err
}
