package design

import "errors"

// TrustedRouter's final retail price, not a declaration of Juice's upstream
// rate. Apply it once, on the completed job's usage, with no further markup.
const (
	InputMicroUSDPerToken  = 29
	OutputMicroUSDPerToken = 18
	MicroUSDPerImage       = 480000
	MaxBillableTokens      = 100_000
	MaxBillableImages      = 20
	JobHoldMicroUSD        = MaxBillableTokens*max(InputMicroUSDPerToken, OutputMicroUSDPerToken) + MaxBillableImages*MicroUSDPerImage
)

func (u *Usage) RetailMicroUSD() (int64, error) {
	if u == nil {
		return 0, errors.New("juice: missing usage")
	}
	for _, count := range []*int64{u.Prompt, u.Completion, u.Images} {
		if count == nil || *count < 0 || *count > 1<<53-1 { // Juice's OpenAPI integer bounds
			return 0, errors.New("juice: invalid billable usage")
		}
	}
	// Input is consumed first. Keep raw usage intact; the cap applies only
	// to the retail bill. Bound each operand before doing any arithmetic.
	input := min(*u.Prompt, MaxBillableTokens)
	output := min(*u.Completion, MaxBillableTokens-input)
	images := min(*u.Images, MaxBillableImages)
	return input*InputMicroUSDPerToken + output*OutputMicroUSDPerToken + images*MicroUSDPerImage, nil
}
