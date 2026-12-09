// Package format3 holds the byte formats of sealed batches, step 2: the
// stored layout that the design calls format 3 (docs/design/sealed-batches.md,
// "Step 2: storage" and Appendix B).
//
// It is formats and nothing else: the canonical structures that a wrap, an
// encryption and a MAC are bound to; the stored objects that are read (an
// artifact, the manifest, the record envelope, the marker of a job given
// up), each with its writer and its reader; and the bytes of a holder mark,
// which is written only. It holds no key, reads no clock, and makes no call. Whoever uses it supplies the data key and decides
// what a job's objects are called.
//
// Three rules shape the code:
//
//   - One spelling. Every stored object has exactly one sequence of bytes for
//     given values: its fields in a fixed order, no white space, integers in
//     decimal without a sign or a leading zero, hex in lower case, base64 in
//     the standard alphabet with padding. A reader accepts that spelling and
//     nothing else, and checks the size before it looks at a byte. So a
//     reader never has to choose between two keys of the same name, never
//     skips a field it does not know, and cannot read what the writer here
//     would not have written.
//
//   - Nothing from an object appears in an error. The errors are fixed
//     values.
//
//   - No way to the cloud key. The package imports the standard library only,
//     and a test pins that list. It cannot name the cloud key service, the
//     batch service or a custody package.
package format3
