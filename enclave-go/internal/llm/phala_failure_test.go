package llm

import (
	"errors"
	"fmt"
	"regexp"
	"testing"
)

func TestPhalaEmbeddingFailure(t *testing.T) {
	valid := regexp.MustCompile(`^[a-z-]{1,24}$`)
	for i := phalaDispatch; i <= phalaBackoff; i++ {
		err := fmt.Errorf("PRIVATE-STATE: %w", i)
		if !errors.Is(err, errPhalaACI) || !valid.MatchString(PhalaEmbeddingFailure(err)) {
			t.Fatal("stage not classified safely")
		}
	}
	for _, err := range []error{nil, errors.New("provider echoed PRIVATE-STATE"), errPhalaACI, phalaFailure(255)} {
		if PhalaEmbeddingFailure(err) != "" {
			t.Fatal("unrecognized error got a stage")
		}
	}
}
