package debug

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestBundleOmitsSSHRecordingToken(t *testing.T) {
	const payload, signature = "recording-payload-secret", "recording-signature-secret"
	for _, anonymize := range []bool{false, true} {
		t.Run(fmt.Sprintf("anonymize=%t", anonymize), func(t *testing.T) {
			g := NewBundleGenerator(GeneratorDependencies{
				SyncResponse: &mgmProto.SyncResponse{
					NetworkMap: &mgmProto.NetworkMap{Serial: 1},
					NetbirdConfig: &mgmProto.NetbirdConfig{SshRecording: &mgmProto.SSHRecordingConfig{
						Required:       true,
						Url:            "https://mgmt.example.com:443",
						TokenPayload:   payload,
						TokenSignature: signature,
					}},
				},
			}, BundleConfig{Anonymize: anonymize})

			path, err := g.Generate()
			require.NoError(t, err)
			t.Cleanup(func() { _ = os.Remove(path) })
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			require.NoError(t, err)

			var sync string
			for _, f := range zr.File {
				rc, err := f.Open()
				require.NoError(t, err)
				content, err := io.ReadAll(rc)
				_ = rc.Close()
				require.NoError(t, err)
				assert.NotContains(t, string(content), payload, "token payload in %s", f.Name)
				assert.NotContains(t, string(content), signature, "token signature in %s", f.Name)
				if strings.Contains(string(content), "sshRecording") {
					sync = string(content)
				}
			}
			require.NotEmpty(t, sync, "the recording config is in the bundle")
			if anonymize {
				assert.NotContains(t, sync, "mgmt.example.com", "the recording URL is anonymized")
			}
		})
	}
}
