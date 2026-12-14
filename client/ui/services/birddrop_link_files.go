//go:build !android && !ios && !freebsd && !js

package services

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const maxLinkNameBytes = 255

var errLinkBadName = errors.New("the file name is not allowed")

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
}
var autoReadNames = map[string]bool{"desktop.ini": true, "autorun.inf": true, "thumbs.db": true}

func validLinkName(name string) error {
	if name == "" || len(name) > maxLinkNameBytes || !utf8.ValidString(name) {
		return errLinkBadName
	}
	if strings.ContainsAny(name, `/\:*?"<>|`) || strings.HasPrefix(name, ".") {
		return errLinkBadName
	}
	if strings.TrimSpace(name) != name || strings.HasSuffix(name, ".") || strings.Contains(name, "   ") {
		return errLinkBadName
	}
	for _, r := range name {
		if !nameRuneAllowed(r) {
			return errLinkBadName
		}
	}
	if autoReadNames[strings.ToLower(name)] || isWindowsDevice(name) {
		return errLinkBadName
	}
	return nil
}

// nameRuneAllowed refuses control, format (bidi, zero-width) and separator
// characters, which can disguise a name, for example its real extension.
func nameRuneAllowed(r rune) bool {
	if r == ' ' {
		return true
	}
	return !unicode.IsControl(r) && !unicode.In(r, unicode.Cf, unicode.Zs, unicode.Zl, unicode.Zp)
}

func isWindowsDevice(name string) bool {
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimSpace(stem))
	if windowsReserved[stem] {
		return true
	}
	for _, prefix := range []string{"COM", "LPT"} {
		rest, ok := strings.CutPrefix(stem, prefix)
		if ok && utf8.RuneCountInString(rest) == 1 && strings.ContainsAny(rest, "0123456789¹²³") {
			return true
		}
	}
	return false
}

func writeLinkUpload(dir, name string, body io.Reader, size int64, progress func(int64)) (string, error) {
	if err := validLinkName(name); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open save folder: %w", err)
	}
	defer root.Close()

	part := ".birddrop-link-" + newTransferID() + ".part"
	f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", fmt.Errorf("create file: %w", err)
	}
	err = copyExactly(f, body, size, progress)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(part)
		return "", err
	}

	saved, err := commitLinkPart(root, part, name)
	if err != nil {
		_ = root.Remove(part)
		return "", err
	}
	return filepath.Join(dir, saved), nil
}

func copyExactly(dst io.Writer, src io.Reader, size int64, progress func(int64)) error {
	w := &progressWriter{w: dst, report: progress}
	n, err := io.Copy(w, io.LimitReader(src, size))
	if err != nil {
		return err
	}
	if n != size {
		return errLinkUploadShort
	}
	var extra [1]byte
	if m, _ := src.Read(extra[:]); m > 0 {
		return errLinkUploadLong
	}
	w.flush()
	return nil
}

type progressWriter struct {
	w        io.Writer
	n, shown int64
	report   func(int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.n += int64(n)
	if p.report != nil && p.n-p.shown >= birdDropLinkProgress {
		p.flush()
	}
	return n, err
}

func (p *progressWriter) flush() {
	if p.report != nil && p.n != p.shown {
		p.shown = p.n
		p.report(p.n)
	}
}

// commitLinkPart gives the part file its final name without ever replacing an
// existing file.
func commitLinkPart(root *os.Root, part, name string) (string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	linked := true
	for i := 0; i < 1000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		var err error
		if linked {
			if err = root.Link(part, candidate); err != nil && !errors.Is(err, fs.ErrExist) {
				// No hard links on this file system (FAT, some shares): copy instead.
				linked = false
			}
		}
		if !linked {
			err = copyToNew(root, part, candidate)
		}
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_ = root.Remove(part)
		return candidate, nil
	}
	return "", errors.New("no free name for the received file")
}

func copyToNew(root *os.Root, from, to string) error {
	src, err := root.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := root.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(to)
	}
	return err
}

func zipFolder(ctx context.Context, w io.Writer, root *os.Root, base string) error {
	zw := zip.NewWriter(w)
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if strings.ContainsAny(p, `\:`) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return addZipFile(zw, root, p, base+"/"+p)
	})
	if err != nil {
		return err
	}
	return zw.Close()
}

func addZipFile(zw *zip.Writer, root *os.Root, name, entry string) error {
	f, info, err := openRegular(root, name)
	if err != nil {
		if errors.Is(err, errNotRegular) {
			return nil
		}
		return err
	}
	defer f.Close()
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = entry
	hdr.Method = zip.Store
	out, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(f, info.Size()))
	return err
}

var errNotRegular = errors.New("not a regular file")

func openRegular(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errNotRegular
	}
	return f, info, nil
}

func attachment(name string) string {
	return mime.FormatMediaType("attachment", map[string]string{"filename": name})
}
