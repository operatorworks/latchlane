package hubinputs

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/operatorworks/latchlane/internal/netpolicy"
	"github.com/operatorworks/latchlane/internal/overlay"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type Inputs struct {
	Target            string   `json:"target"`
	ExistingDropletID string   `json:"existing_droplet_id"`
	OwnerSSHPublicKey string   `json:"owner_ssh_public_key"`
	ExtraTags         []string `json:"extra_tags"`
	Name              string   `json:"name"`
	Region            string   `json:"region"`
	Size              string   `json:"size"`
	MaxMonthlyUSD     int      `json:"max_monthly_usd"`
	AdminCIDRs        []string `json:"admin_cidrs"`
	SSHPublicKey      string   `json:"ssh_public_key"`
	OverlayCIDR       string   `json:"overlay_cidr"`
	AlertEmail        string   `json:"alert_email"`
}

func Defaults() Inputs {
	return Inputs{Target: "new", ExtraTags: []string{}, Region: "nyc3", Size: "s-1vcpu-2gb", MaxMonthlyUSD: 20, OverlayCIDR: overlay.Default}
}

// ReadFile bounds public input bytes, including files that grow after stat.
// Nonblocking, no-follow opens reject FIFOs and final symlinks without waiting.
func ReadFile(path string) ([]byte, error) {
	return ReadBounded(path, 65536)
}

var ErrFileTooLarge = errors.New("unable to read bounded public inputs")

// ReadBounded applies the public-file boundary with a caller-specific byte limit.
func ReadBounded(path string, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, errors.New("invalid public input limit")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "public-inputs")
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid public input file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, ErrFileTooLarge
	}
	return raw, nil
}

func LoadFile(path string) (Inputs, error) {
	raw, err := ReadFile(path)
	if err != nil {
		return Inputs{}, errors.New("unable to read regular public IaC input file")
	}
	return Decode(bytes.NewReader(raw))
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
	tagPattern   = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$")
	idPattern    = regexp.MustCompile("^[1-9][0-9]{0,9}$")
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
	case i.Target != "new" && i.Target != "existing":
		return netip.Prefix{}, errors.New("target must be new or existing")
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
	if i.Target == "existing" {
		id, err := strconv.ParseInt(i.ExistingDropletID, 10, 32)
		if err != nil || id < 1 || !idPattern.MatchString(i.ExistingDropletID) || i.OwnerSSHPublicKey != "" || len(i.ExtraTags) != 0 || i.AlertEmail != "" {
			return netip.Prefix{}, errors.New("existing target requires a canonical positive 32-bit droplet ID and forbids owner key, tags and alerts")
		}
	} else {
		key, err := CanonicalKey([]byte(i.OwnerSSHPublicKey))
		if i.ExistingDropletID != "" || err != nil || key != i.OwnerSSHPublicKey || key == i.SSHPublicKey {
			return netip.Prefix{}, errors.New("new target requires a distinct canonical owner key and no existing droplet ID")
		}
	}
	if len(i.ExtraTags) > 16 {
		return netip.Prefix{}, errors.New("at most 16 extra tags")
	}
	tags := map[string]bool{}
	for _, tag := range i.ExtraTags {
		if !tagPattern.MatchString(tag) || tags[strings.ToLower(tag)] || strings.EqualFold(tag, i.Name) {
			return netip.Prefix{}, errors.New("extra tags must be distinct valid tags different from hub name")
		}
		tags[strings.ToLower(tag)] = true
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
