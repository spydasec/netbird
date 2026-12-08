package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var ErrIncomplete = errors.New("recording is incomplete")

const (
	// chunkSize is the plaintext size per encrypted chunk.
	chunkSize = 32 * 1024
	nonceSize = 12 // standard GCM nonce size
	// streamIDSize is the per-file random ID length used in chunkAAD.
	streamIDSize = 16
	// maxChunkCiphertextLen caps chunk allocation so a bad length can't force ~4GiB.
	maxChunkCiphertextLen = chunkSize + 64
	// finalChunkFlag in the length field marks the last chunk. It is also in the AAD,
	// so it cannot be set on an earlier chunk to hide a truncation.
	finalChunkFlag = 1 << 31
)

type StreamWriter struct {
	w    io.Writer
	gcm  cipher.AEAD
	buf  []byte
	done bool

	streamID      [streamIDSize]byte
	chunkIndex    uint64
	headerWritten bool
}

type StreamReader struct {
	r   io.Reader
	gcm cipher.AEAD
	buf []byte
	eof bool

	streamID   [streamIDSize]byte
	chunkIndex uint64
	headerRead bool
	sawFinal   bool
}

// chunkAAD ties each chunk to its file, index and finality, blocking reorder, splice
// and truncation attacks.
func chunkAAD(streamID [streamIDSize]byte, index uint64, final bool) []byte {
	aad := make([]byte, streamIDSize+9)
	copy(aad, streamID[:])
	binary.BigEndian.PutUint64(aad[streamIDSize:], index)
	if final {
		aad[streamIDSize+8] = 1
	}
	return aad
}

func NewCipher(base64Key string) (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(base64Key)
	if err != nil {
		return nil, fmt.Errorf("decode encryption key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	if isDegenerateKey(key) {
		return nil, fmt.Errorf("encryption key is all one repeated byte, which is never a real key — check it was generated and passed correctly")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}

// isDegenerateKey catches placeholder keys whose bytes are all identical.
func isDegenerateKey(key []byte) bool {
	for _, b := range key[1:] {
		if b != key[0] {
			return false
		}
	}
	return true
}

func GenerateKey() (string, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func NewStreamWriter(w io.Writer, gcm cipher.AEAD) *StreamWriter {
	return &StreamWriter{w: w, gcm: gcm, buf: make([]byte, 0, chunkSize)}
}

func (sw *StreamWriter) Write(p []byte) (int, error) {
	if sw.done {
		return 0, fmt.Errorf("write to closed stream writer")
	}

	total := len(p)
	for len(p) > 0 {
		room := chunkSize - len(sw.buf)
		n := room
		if n > len(p) {
			n = len(p)
		}
		sw.buf = append(sw.buf, p[:n]...)
		p = p[n:]

		if len(sw.buf) == chunkSize {
			if err := sw.seal(false); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

// Flush writes buffered output as a chunk now, so a crash loses at most what
// arrived since the last flush.
func (sw *StreamWriter) Flush() error {
	if sw.done || len(sw.buf) == 0 {
		return nil
	}
	return sw.seal(false)
}

// seal encrypts and writes the buffer as one chunk, then resets it.
func (sw *StreamWriter) seal(final bool) error {
	if !sw.headerWritten {
		if _, err := io.ReadFull(rand.Reader, sw.streamID[:]); err != nil {
			return fmt.Errorf("generate stream id: %w", err)
		}
		if _, err := sw.w.Write(sw.streamID[:]); err != nil {
			return fmt.Errorf("write stream id: %w", err)
		}
		sw.headerWritten = true
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := sw.gcm.Seal(nil, nonce, sw.buf, chunkAAD(sw.streamID, sw.chunkIndex, final))
	sw.chunkIndex++

	if _, err := sw.w.Write(nonce); err != nil {
		return fmt.Errorf("write chunk nonce: %w", err)
	}
	length := uint32(len(ciphertext)) //nolint:gosec // at most maxChunkCiphertextLen
	if final {
		length |= finalChunkFlag
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], length)
	if _, err := sw.w.Write(lenBuf[:]); err != nil {
		return fmt.Errorf("write chunk length: %w", err)
	}
	if _, err := sw.w.Write(ciphertext); err != nil {
		return fmt.Errorf("write chunk ciphertext: %w", err)
	}

	sw.buf = sw.buf[:0]
	return nil
}

// Close writes the remaining output as the final chunk, which may be empty; a
// reader treats a file without one as incomplete.
func (sw *StreamWriter) Close() error {
	if sw.done {
		return nil
	}
	sw.done = true
	return sw.seal(true)
}

func NewStreamReader(r io.Reader, gcm cipher.AEAD) *StreamReader {
	return &StreamReader{r: r, gcm: gcm}
}

func (sr *StreamReader) Read(p []byte) (int, error) {
	if len(sr.buf) == 0 {
		if sr.eof {
			return 0, io.EOF
		}
		if err := sr.readChunk(); err != nil {
			return 0, err
		}
	}

	n := copy(p, sr.buf)
	sr.buf = sr.buf[n:]
	return n, nil
}

func (sr *StreamReader) readChunk() error {
	if !sr.headerRead {
		if _, err := io.ReadFull(sr.r, sr.streamID[:]); err != nil {
			return incomplete(err)
		}
		sr.headerRead = true
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(sr.r, nonce); err != nil {
		if err == io.EOF && sr.sawFinal {
			sr.eof = true
			return io.EOF
		}
		return incomplete(err)
	}
	if sr.sawFinal {
		return errors.New("data after the final chunk")
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(sr.r, lenBuf[:]); err != nil {
		return incomplete(err)
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	final := length&finalChunkFlag != 0
	ciphertextLen := length &^ finalChunkFlag
	if ciphertextLen > maxChunkCiphertextLen {
		return fmt.Errorf("chunk ciphertext length %d exceeds maximum %d: corrupt file", ciphertextLen, maxChunkCiphertextLen)
	}

	ciphertext := make([]byte, ciphertextLen)
	if _, err := io.ReadFull(sr.r, ciphertext); err != nil {
		return incomplete(err)
	}

	plaintext, err := sr.gcm.Open(nil, nonce, ciphertext, chunkAAD(sr.streamID, sr.chunkIndex, final))
	if err != nil {
		return fmt.Errorf("decrypt chunk: %w", err)
	}
	sr.chunkIndex++
	sr.sawFinal = final
	sr.buf = plaintext
	if len(plaintext) == 0 {
		return sr.readChunk()
	}
	return nil
}

func incomplete(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrIncomplete
	}
	return err
}
