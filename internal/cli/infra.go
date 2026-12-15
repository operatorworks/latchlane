package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"

	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/state"
)

type cidrs []string

func (c *cidrs) String() string         { return fmt.Sprint([]string(*c)) }
func (c *cidrs) Set(value string) error { *c = append(*c, value); return nil }

type prepareFlags struct {
	tool, keyFile, ownerKeyFile string
	admin                       cidrs
	tags                        cidrs
	inputs                      hubinputs.Inputs
}

func (f *prepareFlags) bind(flags *flag.FlagSet) {
	f.inputs = hubinputs.Defaults()
	flags.StringVar(&f.inputs.Target, "target", f.inputs.Target, "new or existing")
	flags.StringVar(&f.inputs.ExistingDropletID, "existing-droplet-id", "", "existing droplet ID")
	flags.StringVar(&f.ownerKeyFile, "owner-ssh-public-key-file", "", "distinct owner public key path for new hosts")
	flags.Var(&f.tags, "extra-tag", "new droplet extra tag; repeat as needed")
	flags.StringVar(&f.tool, "iac", "", "recorded IaC backend")
	flags.StringVar(&f.inputs.Name, "name", "", "unique hub name")
	flags.StringVar(&f.inputs.Region, "region", f.inputs.Region, "NYC region")
	flags.StringVar(&f.inputs.Size, "size", f.inputs.Size, "Droplet size")
	flags.IntVar(&f.inputs.MaxMonthlyUSD, "max-monthly-usd", f.inputs.MaxMonthlyUSD, "monthly price ceiling")
	flags.StringVar(&f.inputs.AlertEmail, "alert-email", "", "optional alert email")
	flags.StringVar(&f.keyFile, "ssh-public-key-file", "", "OpenSSH Ed25519 public key path")
	flags.Var(&f.admin, "admin-cidr", "public IPv4 CIDR for SSH; repeat as needed")
}

type prepared struct {
	IaC      string   `json:"iac"`
	Filename string   `json:"filename"`
	Hub      string   `json:"hub_overlay_address"`
	Warnings []string `json:"warnings"`
}

func (c command) prepare(store *state.Store, record *state.State, flags prepareFlags) (prepared, error) {
	if flags.tool != record.IaC {
		return prepared{}, inputError("--iac must match initialized state.")
	}
	if flags.keyFile == "" {
		return prepared{}, inputError("Specify --ssh-public-key-file.")
	}
	key, err := readPublicKey(flags.keyFile)
	if err != nil {
		if errors.Is(err, errPublicKeyContent) {
			return prepared{}, inputError("Invalid canonical SSH public key.")
		}
		return prepared{}, publicError("Unable to read SSH public key file.")
	}
	inputs := flags.inputs
	inputs.AdminCIDRs = []string(flags.admin)
	inputs.ExtraTags = append([]string{}, flags.tags...)
	if flags.ownerKeyFile != "" {
		owner, err := readPublicKey(flags.ownerKeyFile)
		if err != nil {
			if errors.Is(err, errPublicKeyContent) {
				return prepared{}, inputError("Invalid canonical owner public key.")
			}
			return prepared{}, publicError("Unable to read owner public key file.")
		}
		inputs.OwnerSSHPublicKey = owner
	}
	inputs.SSHPublicKey = key
	inputs.OverlayCIDR = record.Network.CIDR.String()
	prefix, err := inputs.Validate()
	if err != nil {
		return prepared{}, inputError(err.Error())
	}
	data, err := json.MarshalIndent(inputs, "", "  ")
	if err != nil {
		return prepared{}, err
	}
	name := inputsPath
	if err := store.Write(name, append(data, '\n'), false); err != nil {
		return prepared{}, err
	}
	result := prepared{record.IaC, filepath.Join(store.Path, name), overlay.Hub(prefix).String(), overlay.Warnings(prefix)}
	return result, nil
}

var errPublicKeyContent = errors.New("invalid public key content")

func readPublicKey(path string) (string, error) {
	raw, err := hubinputs.ReadBounded(path, 8192)
	if errors.Is(err, hubinputs.ErrFileTooLarge) {
		return "", errPublicKeyContent
	}
	if err != nil {
		return "", err
	}
	canonical, err := hubinputs.CanonicalKey(raw)
	if err != nil {
		return "", errPublicKeyContent
	}
	return canonical, nil
}

// validateInputs checks the original JSON before Terraform can coerce its types.
func (c command) validateInputs(path string) error {
	if !filepath.IsAbs(path) {
		return inputError("Inputs file must be absolute.")
	}
	raw, err := hubinputs.ReadFile(path)
	if err != nil {
		return inputError("Unable to read public IaC inputs.")
	}
	effective, err := hubinputs.Decode(bytes.NewReader(raw))
	if err != nil {
		return inputError(err.Error())
	}
	return c.emit(validatedInputs{fmt.Sprintf("%x", sha256.Sum256(raw)), effective})
}

// validatedInputs contains only validated public deployment inputs.
type validatedInputs struct {
	Hash      string           `json:"inputs_sha256"`
	Effective hubinputs.Inputs `json:"effective_inputs"`
}

func (validatedInputs) publicResult() {}

// validateLegacyInputs preserves the foundation command's compact status output.
func (c command) validateLegacyInputs(path string) error {
	if !filepath.IsAbs(path) {
		return inputError("Inputs file must be absolute.")
	}
	if _, err := hubinputs.LoadFile(path); err != nil {
		return inputError(err.Error())
	}
	if c.json {
		return json.NewEncoder(c.out).Encode(struct {
			Valid bool `json:"valid"`
		}{true})
	}
	_, err := fmt.Fprintln(c.out, "Inputs are valid.")
	return err
}
