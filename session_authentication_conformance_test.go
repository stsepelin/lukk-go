//go:build integration && conformance

package lukk

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"reflect"
	"testing"
)

func TestPHPSessionAuthentication(t *testing.T) {
	// Compare actual repository records, including the way PHP serializes
	// slashes and Unicode when applying the 256-byte method-list limit.
	input := sessionRecords()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "php", "-r", `
require "../lukk/vendor/autoload.php";
$rows = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
echo json_encode(array_map(fn ($row) => Lukk\Support\SessionAuthentication::decode($row)->encode() ?? "", $rows), JSON_THROW_ON_ERROR);
`)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("PHP session records: %v: %s", err, out)
	}
	var ref []string
	if err = json.Unmarshal(out, &ref); err != nil || len(ref) != len(input) {
		t.Fatal("invalid PHP result", err)
	}
	for i, raw := range input {
		got := DecodeSessionAuthentication(raw)
		if encoded := got.Encode(); encoded != ref[i] || !reflect.DeepEqual(got, DecodeSessionAuthentication(encoded)) {
			t.Errorf("record %d: Go encoded %q, PHP encoded %q", i, encoded, ref[i])
		}
	}
	t.Logf("%d PHP session authentication records", len(input))
}
