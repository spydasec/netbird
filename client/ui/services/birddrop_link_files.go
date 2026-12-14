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
	"unicode"
	"unicode/utf8"
)

const maxLinkNameBytes = 255

var errLinkBadName = errors.New("the file name is not allowed")

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

func validLinkName(name string) error {
	if name == "" || len(name) > maxLinkNameBytes || !utf8.ValidString(name) {
		return errLinkBadName
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\:*?"<>|`) {
		return errLinkBadName
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return errLinkBadName
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errLinkBadName
		}
	}
	stem, _, _ := strings.Cut(name, ".")
	if windowsReserved[strings.ToUpper(strings.TrimSpace(stem))] {
		return errLinkBadName
	}
	return nil
}

func writeLinkUpload(dir, name string, body io.Reader, size int64, progress func(int64)) (string, error) {
	if err := validLinkName(name); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()

	part := ".birddrop-link-" + newTransferID() + ".part"
	f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", fmt.Errorf("create file in %s: %w", dir, err)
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

func commitLinkPart(root *os.Root, part, name string) (string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 0; i < 1000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		err := root.Link(part, candidate)
		if err == nil {
			_ = root.Remove(part)
			return candidate, nil
		}
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		// Some file systems have no hard links; check, then rename.
		if _, serr := root.Lstat(candidate); serr == nil {
			continue
		} else if !errors.Is(serr, fs.ErrNotExist) {
			return "", serr
		}
		if err := root.Rename(part, candidate); err != nil {
			return "", err
		}
		return candidate, nil
	}
	return "", errors.New("no free name for the received file")
}

func zipFolder(ctx context.Context, w io.Writer, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	zw := zip.NewWriter(w)
	base := filepath.Base(dir)
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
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
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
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
	_, err = io.Copy(out, f)
	return err
}

func attachment(name string) string {
	return mime.FormatMediaType("attachment", map[string]string{"filename": name})
}
