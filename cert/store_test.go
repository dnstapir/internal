package cert

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

func TestStore(t *testing.T) {
	t.Run("path needs to exist", func(t *testing.T) {
		if _, err := NewStore(
			filepath.Join(t.ArtifactDir(), "non-existing"),
			filepath.Join(t.ArtifactDir(), "datakey-priv.json"),
		); err == nil {
			t.Fatalf("error expected")
		}
	})

	t.Run("key needs to exist", func(t *testing.T) {
		if _, err := NewStore(
			filepath.Join(t.ArtifactDir()),
			filepath.Join(t.ArtifactDir(), "datakey-priv.json"),
		); err == nil {
			t.Fatalf("error expected")
		}
	})

	t.Run("key needs to be a valid key", func(t *testing.T) {
		if err := os.WriteFile(
			filepath.Join(t.ArtifactDir(), "datakey-priv.json"),
			[]byte("NOT A VALID KEY"),
			0o660,
		); err != nil {
			t.Fatal(err)
		}
		if _, err := NewStore(
			filepath.Join(t.ArtifactDir()),
			filepath.Join(t.ArtifactDir(), "datakey-priv.json"),
		); err == nil {
			t.Fatalf("error expected")
		}
	})

	t.Run("with only renewal key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := NewNodeman(t, RenewalKey)
			HTTPClient = n.GetClient(t)

			_, err := NewStore(t.ArtifactDir(), filepath.Join(t.ArtifactDir(), "datakey-priv.json"))
			if err != nil {
				t.Fatalf("could not create new store: %v", err)
			}
			n.AssertServerCalls(t, 1)
			n.AssertFile(t, RenewalKey, FileNotChanged)
			n.AssertFile(t, PrivateKey, FileUpdated)
			n.AssertFile(t, Cert, FileUpdated)
		})
	})

	t.Run("with mTLS key present", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := NewNodeman(t, RenewalKey, PrivateKey)
			HTTPClient = n.GetClient(t)

			_, err := NewStore(t.ArtifactDir(), filepath.Join(t.ArtifactDir(), "datakey-priv.json"))
			if err != nil {
				t.Fatalf("could not create new store: %v", err)
			}
			n.AssertServerCalls(t, 1)
			n.AssertFile(t, RenewalKey, FileNotChanged)
			n.AssertFile(t, PrivateKey, FileNotChanged)
			n.AssertFile(t, Cert, FileUpdated)
		})
	})

	t.Run("with certs but no private key present", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := NewNodeman(t, RenewalKey, Cert)
			HTTPClient = n.GetClient(t)

			_, err := NewStore(t.ArtifactDir(), filepath.Join(t.ArtifactDir(), "datakey-priv.json"))
			if err != nil {
				t.Fatalf("could not create new store: %v", err)
			}
			n.AssertServerCalls(t, 1)
			n.AssertFile(t, RenewalKey, FileNotChanged)
			n.AssertFile(t, PrivateKey, FileUpdated)
			n.AssertFile(t, Cert, FileUpdated)
		})
	})

	t.Run("with all files present", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := NewNodeman(t, RenewalKey, PrivateKey, Cert)
			HTTPClient = n.GetClient(t)

			s, err := NewStore(t.ArtifactDir(), filepath.Join(t.ArtifactDir(), "datakey-priv.json"))
			if err != nil {
				t.Fatalf("could not create new store: %v", err)
			}
			go s.Renewer(t.Context())

			n.AssertFile(t, RenewalKey, FileNotChanged)
			n.AssertFile(t, PrivateKey, FileNotChanged)
			n.AssertFile(t, Cert, FileNotChanged)

			for i := range uint64(10) {
				n.AssertServerCalls(t, i)
				synctest.Sleep(renewalInterval)
				n.AssertServerCalls(t, i+1)
				n.AssertFile(t, RenewalKey, FileNotChanged)
				n.AssertFile(t, PrivateKey, FileNotChanged)
				n.AssertFile(t, Cert, FileUpdated)
			}
		})
	})
}
