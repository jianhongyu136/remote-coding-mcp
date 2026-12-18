package secretstore

import (
	"errors"
	"strings"
	"testing"
)

func TestResolverVariantsAndFailureSemantics(t *testing.T) {
	mem := NewMemoryStore()
	if err := mem.Set("auth/bearer_token", "sec-value-123"); err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	r := NewResolver(mem)
	r.SetLookupEnv(func(k string) (string, bool) {
		if k == "TEST_TOKEN" {
			return "env-value-456", true
		}
		return "", false
	})

	// secret://
	res, err := r.Resolve("secret://auth/bearer_token")
	if err != nil || res.Value != "sec-value-123" || res.Source != "secret" || res.Plaintext {
		t.Fatalf("unexpected secret resolve result: %+v, err=%v", res, err)
	}

	// env://
	res, err = r.Resolve("env://TEST_TOKEN")
	if err != nil || res.Value != "env-value-456" || res.Source != "env" || res.Plaintext {
		t.Fatalf("unexpected env resolve result: %+v, err=%v", res, err)
	}

	// missing env://
	if _, err := r.Resolve("env://MISSING_VAR"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing env, got %v", err)
	}

	// plaintext literal rejected without leaking value
	_, err = r.Resolve("super-secret-literal-value")
	if !errors.Is(err, ErrPlaintextDisallowed) {
		t.Fatalf("expected ErrPlaintextDisallowed, got %v", err)
	}
	if strings.Contains(err.Error(), "super-secret-literal-value") {
		t.Fatalf("error leaked plaintext secret: %v", err)
	}

	// locked store does not silently create or rotate
	mem.SetError(ErrLocked)
	if _, err := r.Resolve("secret://auth/bearer_token"); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
	if _, _, err := r.CreateIfMissing("auth/new"); !errors.Is(err, ErrLocked) {
		t.Fatalf("CreateIfMissing must propagate ErrLocked, got %v", err)
	}
	if _, err := r.Rotate("auth/bearer_token"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Rotate must propagate ErrLocked, got %v", err)
	}

	// unavailable store does not silently create or rotate
	mem.SetError(ErrUnavailable)
	if _, _, err := r.CreateIfMissing("auth/new"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("CreateIfMissing must propagate ErrUnavailable, got %v", err)
	}

	// normal missing -> create once, then idempotent, then explicit rotate
	mem.SetError(nil)
	tok1, created, err := r.CreateIfMissing("auth/auto")
	if err != nil || !created || len(tok1) < 32 {
		t.Fatalf("CreateIfMissing create failed: tok=%q created=%v err=%v", tok1, created, err)
	}
	tok2, created, err := r.CreateIfMissing("auth/auto")
	if err != nil || created || tok2 != tok1 {
		t.Fatalf("CreateIfMissing should be idempotent: tok=%q created=%v err=%v", tok2, created, err)
	}
	tok3, err := r.Rotate("auth/auto")
	if err != nil || tok3 == tok1 {
		t.Fatalf("Rotate should generate new token: err=%v", err)
	}
}
