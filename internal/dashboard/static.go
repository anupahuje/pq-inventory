package dashboard

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// inlineCSS returns the stylesheet with both fonts embedded as data URIs.
func inlineCSS() (string, error) {
	css, err := assets.ReadFile("static/app.css")
	if err != nil {
		return "", err
	}
	out := string(css)
	for _, f := range []string{"Geist-Variable.woff2", "GeistMono-Variable.woff2"} {
		b, err := assets.ReadFile("static/fonts/" + f)
		if err != nil {
			return "", err
		}
		ref := `url("fonts/` + f + `")`
		if !strings.Contains(out, ref) {
			return "", errors.New("dashboard: font reference missing from app.css: " + f)
		}
		out = strings.Replace(out, ref, `url("data:font/woff2;base64,`+base64.StdEncoding.EncodeToString(b)+`")`, 1)
	}
	return out, nil
}

// WriteHTML writes one self-contained report.html: styles, fonts and script
// are inlined and the page loads nothing from the network.
func WriteHTML(w io.Writer, r *report.Report, o Options) error {
	if r == nil {
		return errors.New("dashboard: no report to write")
	}
	r = sanitize(r)
	css, err := inlineCSS()
	if err != nil {
		return err
	}
	theme, err := assets.ReadFile("static/theme.js")
	if err != nil {
		return err
	}
	js, err := assets.ReadFile("static/app.js")
	if err != nil {
		return err
	}
	vs := viewsOf(r.Findings)
	products, without := buildProducts(vs)
	ov := buildOverview(r, nil, nil)
	data := map[string]any{
		"CSS": template.CSS(css), "ThemeJS": template.JS(theme), "JS": template.JS(js),
		"O": ov, "T": buildTLS(r), "Findings": vs, "Products": products, "Without": without,
		"Selects": selects(filter{}, vs), "Version": o.Version,
	}
	var buf bytes.Buffer
	if err := templates["report"].ExecuteTemplate(&buf, "report", data); err != nil {
		return err
	}
	_, err = w.Write(buf.Bytes())
	return err
}
