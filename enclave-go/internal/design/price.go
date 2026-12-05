package design

import (
	"errors"
	"math"
)

// TrustedRouter's final retail price, not a declaration of Juice's upstream
// rate. Apply it once, on the completed job's usage, with no further markup.
const (
	InputMicroUSDPerToken  = 29
	OutputMicroUSDPerToken = 18
	MicroUSDPerImage       = 480000
)

func (u *Usage) RetailMicroUSD() (int64, error) {
	if u == nil {
		return 0, errors.New("juice: missing usage")
	}
	var total int64
	for _, item := range []struct {
		count *int64
		unit  int64
	}{
		{u.Prompt, InputMicroUSDPerToken}, {u.Completion, OutputMicroUSDPerToken}, {u.Images, MicroUSDPerImage},
	} {
		if item.count == nil || *item.count < 0 || *item.count > (math.MaxInt64-total)/item.unit {
			return 0, errors.New("juice: invalid billable usage")
		}
		total += *item.count * item.unit
	}
	return total, nil
}
