package lukk

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
)

type pruneCommand struct{ days int }

func (*pruneCommand) Name() string { return "lukk:prune" }
func (*pruneCommand) Description() string {
	return "Prune expired sessions, challenges and spent counters"
}
func (p *pruneCommand) Flags(f *flag.FlagSet) {
	f.IntVar(&p.days, "lockout-days", 30, "Keep inactive counters for this many days")
}
func (p *pruneCommand) Run(ctx context.Context, c *console.Console) error {
	var servers []*Server
	for _, name := range GuardNames(ctx) {
		s, err := Guard(ctx, name)
		if err != nil {
			return err
		}
		servers = append(servers, s)
	}
	return p.execute(ctx, c, servers...)
}

func (p *pruneCommand) execute(ctx context.Context, c *console.Console, servers ...*Server) error {
	var total PruneReport
	for _, s := range servers {
		report, err := s.PruneWithReport(ctx, p.days)
		if err != nil {
			return err
		}
		total.add(report)
	}
	for _, sweep := range []struct {
		name  string
		count int64
	}{
		{"refresh token(s)", total.RefreshTokens}, {"lockout counter(s)", total.Lockouts}, {"orphaned passkey(s)", total.Passkeys},
	} {
		if sweep.count < 0 {
			c.Linef("Pruned %s (count unavailable).", sweep.name)
		} else {
			c.Linef("Pruned %d %s.", sweep.count, sweep.name)
		}
	}
	return nil
}

type releaseCommand struct{ guard, purpose string }

func (*releaseCommand) Name() string        { return "lukk:release" }
func (*releaseCommand) Description() string { return "Release an account lockout" }
func (*releaseCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "subject", Description: "Login identifier or user ID", Required: true}}
}
func (p *releaseCommand) Flags(f *flag.FlagSet) {
	f.StringVar(&p.guard, "guard", "", "Guard name")
	f.StringVar(&p.purpose, "purpose", "login", "login, confirm or two_factor")
}
func (p *releaseCommand) Run(ctx context.Context, c *console.Console) error {
	s, err := Guard(ctx, strings.TrimSpace(p.guard))
	if err != nil {
		return err
	}
	return p.execute(ctx, c, s, c.Args[0])
}

func (p *releaseCommand) execute(ctx context.Context, c *console.Console, s *Server, subject string) error {
	subject, purpose := strings.TrimSpace(subject), strings.TrimSpace(p.purpose)
	result, err := s.releaseLockout(ctx, subject, purpose)
	if err != nil {
		return err
	}
	if !result.cleared {
		return fmt.Errorf("No %s lock found for [%s] on guard [%s].", purpose, subject, s.cfg.Guard)
	}
	if result.held {
		c.Linef("Released the %s lock on [%s].", purpose, subject)
	} else {
		c.Linef("No %s lock was held for [%s]; cleared its failure count.", purpose, subject)
	}
	return nil
}

// Release clears a lock or a pending failure count. It is idempotent for
// application callers. The console command also reports missing counters.
func (s *Server) Release(ctx context.Context, subject, purpose string) error {
	_, err := s.releaseLockout(ctx, strings.TrimSpace(subject), strings.TrimSpace(purpose))
	return err
}

func (s *Server) releaseLockout(ctx context.Context, subject, purpose string) (releaseResult, error) {
	if purpose != "login" && purpose != "two_factor" && purpose != "confirm" {
		return releaseResult{}, errors.New(`--purpose must be "login", "two_factor" or "confirm".`)
	}
	q := request{Server: s}
	var result releaseResult
	err := q.withTransaction(ctx, func() error {
		var err error
		if purpose == "login" {
			q.a, err = byIdentifier(q.tx, s.cfg.Identifier, subject)
			if normalized := strings.ToLower(subject); errors.Is(err, sql.ErrNoRows) && normalized != subject {
				q.a, err = byIdentifier(q.tx, s.cfg.Identifier, normalized)
			}
		} else {
			q.a, err = bySubject(q.tx, subject)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result, err = q.clearCounters(purpose, subject)
		return err
	})
	if err != nil {
		return releaseResult{}, err
	}
	return result, nil
}

type secretCommand struct {
	standalone  bool
	guard       string
	force, show bool
}

func (*secretCommand) Name() string        { return "lukk:secret" }
func (*secretCommand) Description() string { return "Generate an HS256 signing secret" }
func (p *secretCommand) Flags(f *flag.FlagSet) {
	f.StringVar(&p.guard, "guard", "", "Guard name")
	f.BoolVar(&p.force, "f", false, "Replace an existing key")
	f.BoolVar(&p.force, "force", false, "Replace an existing key")
	f.BoolVar(&p.show, "show", false, "Print the key instead of writing it")
}
func (p *secretCommand) Run(ctx context.Context, c *console.Console) error {
	var raw [32]byte
	rand.Read(raw[:])
	value := hex.EncodeToString(raw[:])
	if p.show {
		c.Line(value)
		return nil
	}
	path := ".env"
	if !p.standalone {
		path = filepath.Join(config.From(ctx).App.BasePath, ".env")
	}
	if err := p.write(ctx, c, path, value); err != nil {
		return err
	}
	c.Line("Lukk signing secret set successfully.")
	return nil
}

func (p *secretCommand) write(ctx context.Context, c *console.Console, path, value string) error {
	key := "LUKK_SECRET"
	if guard := strings.TrimSpace(p.guard); guard != "" {
		if !guardName.MatchString(guard) {
			return errors.New(`A guard name may only contain letters, digits, "_" and "-".`)
		}
		key = "LUKK_" + strings.ToUpper(strings.ReplaceAll(guard, "-", "_")) + "_SECRET"
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return errors.New("No .env file found. Create one before running lukk:secret.")
	}
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	found := -1
	var current string
	for i, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "export ")) != key {
			continue
		}
		if found >= 0 {
			return errors.New("duplicate key in environment file")
		}
		found, current = i, strings.TrimSpace(v)
	}
	if !p.force && current != "" && current != "false" {
		yes, err := c.Confirm(ctx, "A Lukk secret already exists. Overwrite it?", false)
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("key already set, use --force to replace")
		}
	}
	var contents string
	if found >= 0 {
		lines[found] = key + "=" + value
		contents = strings.Join(lines, "\n") + "\n"
	} else {
		contents = strings.TrimRight(string(data), "\n") + "\n\n" + key + "=" + value + "\n"
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".lukk-env-*")
	if err != nil {
		return err
	}
	return commitSecret(file, path, data, contents)
}

// A failed write or close must leave the original environment file intact.
func commitSecret(file *os.File, path string, data []byte, contents string) error {
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(contents)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	// A prompt may have been open while another process edited .env.
	latest, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, latest) {
		return errors.New("environment file changed while updating the Lukk secret")
	}
	return os.Rename(file.Name(), path)
}

type keyCommand struct{ algorithm, kid string }

func (*keyCommand) Name() string        { return "lukk:keygen" }
func (*keyCommand) Description() string { return "Generate an asymmetric signing key pair" }
func (p *keyCommand) Flags(f *flag.FlagSet) {
	f.StringVar(&p.algorithm, "algorithm", "RS256", "RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87")
	f.StringVar(&p.kid, "kid", "", "Key identifier")
}
func (p *keyCommand) Run(ctx context.Context, c *console.Console) error {
	algorithm := strings.ToUpper(strings.TrimSpace(p.algorithm))
	kid := keyID(strings.TrimSpace(p.kid))
	pair, err := keyPair(algorithm, kid)
	if err != nil {
		return err
	}
	// Keep the command's copyable PEM blocks and environment instructions
	// separated exactly as in the PHP command. GenerateKeys returns raw PEM.
	c.NewLine()
	c.Linef("   INFO  Generated an %s keypair (kid: %s).  ", algorithm, kid)
	c.NewLine()
	c.NewLine()
	c.Line(strings.Replace(pair, "\n-----BEGIN PUBLIC KEY-----", "\n\n-----BEGIN PUBLIC KEY-----", 1))
	c.NewLine()
	c.Line("Store the keys, then set in your .env:")
	c.Linef("LUKK_ALGORITHM=%s", algorithm)
	c.Linef("LUKK_ACTIVE_KID=%s", kid)
	c.Line("LUKK_PRIVATE_KEY=@/path/to/private.pem   # or paste the PEM inline")
	c.Line("LUKK_PUBLIC_KEY=@/path/to/public.pem")
	return nil
}

func keyID(kid string) string {
	if kid != "" {
		return kid
	}
	var buf [4]byte
	rand.Read(buf[:])
	return "k" + hex.EncodeToString(buf[:])
}

// GenerateKeys returns the algorithm and key ID followed by both PEM blocks.
func GenerateKeys(algorithm, kid string) (string, error) {
	algorithm = strings.ToUpper(algorithm)
	kid = keyID(kid)
	pair, err := keyPair(algorithm, kid)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("LUKK_ALGORITHM=%s\nLUKK_ACTIVE_KID=%s\n%s", algorithm, kid, pair), nil
}

func keyPair(algorithm, kid string) (string, error) {
	if !guardName.MatchString(kid) {
		return "", errors.New("invalid key ID")
	}
	key, err := generateSigningKey(algorithm)
	if err != nil {
		return "", err
	}
	return encodeKeyPair(key, key.Public())
}

func generateSigningKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "ML-DSA-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	case "RS256":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "ES384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ES256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("Unsupported algorithm [%s]. Use RS256, ES256, ES384, ML-DSA-44, ML-DSA-65 or ML-DSA-87.", algorithm)
	}
}

func encodeKeyPair(private crypto.PrivateKey, public crypto.PublicKey) (string, error) {
	priv, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", err
	}
	pub, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})), nil
}

// RunCommand exposes the same maintenance commands to the loopback executable.
// Key generation works before a signing key or database exists.
func RunCommand(ctx context.Context, s *Server, args []string, c *console.Console) error {
	if len(args) == 0 {
		return errors.New("expected a Lukk command")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(c.Stderr())
	switch args[0] {
	case "lukk:secret":
		cmd := secretCommand{standalone: true}
		cmd.Flags(flags)
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected secret arguments")
		}
		return cmd.Run(ctx, c)
	case "lukk:keygen":
		cmd := keyCommand{}
		cmd.Flags(flags)
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected key arguments")
		}
		return cmd.Run(ctx, c)
	case "lukk:prune":
		cmd := pruneCommand{}
		cmd.Flags(flags)
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if s == nil || flags.NArg() != 0 {
			return errors.New("expected a configured database and no arguments")
		}
		return cmd.execute(ctx, c, s)
	case "lukk:release":
		cmd := releaseCommand{}
		cmd.Flags(flags)
		rest := args[1:]
		if len(rest) > 1 && !strings.HasPrefix(rest[0], "-") {
			rest = append(append([]string{}, rest[1:]...), rest[0])
		}
		if err := flags.Parse(rest); err != nil {
			return err
		}
		if s == nil || flags.NArg() != 1 || strings.TrimSpace(cmd.guard) != "" && strings.TrimSpace(cmd.guard) != s.cfg.Guard {
			return errors.New("expected a subject and configured guard")
		}
		return cmd.execute(ctx, c, s, flags.Arg(0))
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
