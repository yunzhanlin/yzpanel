package executor

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestBoundedBufferCopyAndStringLimits(t *testing.T) {
	for _, mode := range []string{"reader_from", "io_copy", "string", "pipe"} {
		t.Run(mode, func(t *testing.T) {
			buf := &boundedBuffer{max: 8}
			input := strings.Repeat("x", 100000)
			var n int64
			var e error
			switch mode {
			case "reader_from":
				n, e = buf.ReadFrom(strings.NewReader(input))
			case "io_copy":
				// Hide the source's WriterTo to exercise the destination's ReaderFrom.
				n, e = io.Copy(buf, struct{ io.Reader }{strings.NewReader(input)})
			case "string":
				var written int
				written, e = io.WriteString(buf, input)
				n = int64(written)
			case "pipe":
				read, write, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer read.Close()
				done := make(chan error, 1)
				go func() {
					_, err := io.WriteString(write, input)
					ce := write.Close()
					if err == nil {
						err = ce
					}
					done <- err
				}()
				n, e = io.Copy(buf, read)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if e != nil || n != int64(len(input)) || buf.Len() != 8 || !buf.truncated || buf.String() != input[:8] {
				t.Fatal("stream not drained within retained output limit")
			}
		})
	}
}
