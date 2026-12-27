package adapter

import (
	"bytes"
	"strings"
)

// SplitSSEEvent is a bufio.SplitFunc for what an upstream sends. Each token is
// one event, without the line end of its last line and without the blank line
// after it. A line may end in CRLF, LF or CR. An event that ends in a CR is
// there at once: if an LF follows, it reads as one more blank line.
func SplitSSEEvent(data []byte, atEOF bool) (int, []byte, error) {
	start := 0
	for start < len(data) && (data[start] == '\n' || data[start] == '\r') {
		start++
	}
	line, end := start, start // the current line's start, the last one's end
	for i := start; i < len(data); i++ {
		if data[i] != '\n' && data[i] != '\r' {
			continue
		}
		if i == line {
			return i + 1, data[start:end], nil
		}
		end = i
		if data[i] == '\r' && i+1 < len(data) && data[i+1] == '\n' {
			i++
		}
		line = i + 1
	}
	if atEOF && start < len(data) {
		if line < len(data) {
			end = len(data) // the last line has no end
		}
		return len(data), data[start:end], nil
	}
	return start, nil, nil
}

// PlainSSEEvent frames an event of an upstream as the relays read it: lines that
// end in LF, a space after "event:" and "data:", an event line that names it,
// from its data's type if the upstream sent none, and one data line if its data
// is a JSON object. Comments and other fields stay. An event that is framed like
// that already, or whose data nobody can read, is returned as it is.
func PlainSSEEvent(event []byte) []byte {
	var name []byte
	dataLines := 0
	plain := bytes.IndexByte(event, '\r') < 0
	for rest, more := event, true; more; {
		var line []byte
		line, rest, more = cutSSELine(rest)
		switch field, value := sseField(line); {
		case bytes.Equal(field, sseEventField):
			name = value
			plain = plain && bytes.HasPrefix(line, []byte("event: "))
		case bytes.Equal(field, sseDataField):
			dataLines++
			plain = plain && bytes.HasPrefix(line, []byte("data: "))
		}
	}
	if plain && (dataLines == 0 || dataLines == 1 && len(name) > 0) {
		return event
	}

	data := make([][]byte, 0, dataLines)
	var others bytes.Buffer
	for rest, more := event, true; more; {
		var line []byte
		line, rest, more = cutSSELine(rest)
		switch field, value := sseField(line); {
		case bytes.Equal(field, sseDataField):
			data = append(data, value)
		case !bytes.Equal(field, sseEventField):
			others.Write(line)
			others.WriteByte('\n')
		}
	}
	joined := bytes.Join(data, []byte("\n"))
	object := losslessObject(joined)
	if object == nil && plain {
		return event
	}
	if object != nil {
		// A line end in valid JSON is only ever space between two tokens.
		data = [][]byte{bytes.ReplaceAll(joined, []byte("\n"), nil)}
		if kind := getString(object, "type"); len(name) == 0 && !strings.ContainsAny(kind, "\r\n") {
			name = []byte(kind)
		}
	}
	var out bytes.Buffer
	if len(name) > 0 {
		out.WriteString("event: ")
		out.Write(name)
		out.WriteByte('\n')
	}
	out.Write(others.Bytes())
	for _, line := range data {
		out.WriteString("data: ")
		out.Write(line)
		out.WriteByte('\n')
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}
