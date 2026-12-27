package llm

import (
	"bufio"
	"io"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// RelayAnthropicStream passes on a native Anthropic stream, event by event, each
// after a check for a provider's error. Every relay behind it reads "event: name"
// and one line of data, so events that an upstream frames otherwise are framed
// like that here (adapter.PlainSSEEvent). Otherwise their usage would not be
// billed, or their end not be seen.
func RelayAnthropicStream(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), adapter.MaxSSEBlockBytes)
	scanner.Split(adapter.SplitSSEEvent)
	for scanner.Scan() {
		event := adapter.PlainSSEEvent(scanner.Bytes())
		name, data := adapter.ParseSSEBlock(event)
		if err := upstreamerror.CheckEvent(name, strings.Join(data, "\n")); err != nil {
			return err
		}
		if _, err := io.WriteString(w, string(event)+"\n\n"); err != nil {
			return err
		}
	}
	return scanner.Err()
}
