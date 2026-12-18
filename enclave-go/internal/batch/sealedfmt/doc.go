// Package sealedfmt holds the byte formats of sealed batches, step 3: sealed
// requests and sealed answers (docs/design/sealed-batches-step-3.md, its
// Appendix C and "The answers that carry these objects").
//
// It is formats and nothing else: the header of a sealed batch, its hash and
// the batch id; the canonical structures that an HPKE context, an answer and
// a signature are bound to; the create's HPKE context opened in order; an
// answer and a validation error's detail sealed to the result key; the
// receipt, the signed refusal, the answers' and the summary's signatures;
// every JSON object of Appendix C's table, each with its writer and its
// strict reader; the readers of the API's answers that carry those objects;
// and the client's checks of a finished job. It holds no key of its own,
// reads no clock and makes no call. Whoever uses it supplies the keys: the
// epoch's result-signing key as a SignFunc, and the opening side of the
// create's context as an Opener (custody's keyring in the gateway).
//
// Four rules shape the code:
//
//   - One spelling for what is stored. Every stored object, and every object
//     that a client hashes or verifies, has exactly one sequence of bytes for
//     given values, by the rules of Appendix B of sealed-batches.md. A reader
//     accepts that spelling and nothing else, and checks the size before it
//     looks at a byte.
//
//   - Ordinary JSON for what the API answers. An answer of the API is read as
//     stock JSON parsers read it (members in any order, the last of a member
//     given twice), after its bytes have been checked to be UTF-8 without a
//     byte order mark. Only the objects that are hashed or verified are taken
//     out of it, written again in their one spelling, and checked as such.
//
//   - Nothing from an object appears in an error. The errors are fixed
//     values; a few carry an index or the number of a check, never content.
//
//   - Sealing takes no given randomness. Production code seals and opens
//     with crypto/hpke, which draws its own. The tests reproduce the vectors'
//     sending side with randomness of their own choosing, in code that only
//     the tests compile.
//
// The package imports the standard library and format3 only, and a test pins
// that list: it cannot name the cloud key service, the batch service or a
// custody package. The batch service's storage reads its manifest, and the
// sealed create uses its request, header, receipt, refusal and detail
// formats.
package sealedfmt
