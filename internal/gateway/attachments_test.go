package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func filePart(kind, name string, data []byte, external bool) gmailPart {
	p := textPart(kind, string(data))
	p.Filename = name
	if external {
		p.Body.AttachmentID = "google-private-reference"
		p.Body.Data = ""
	}
	return p
}

func installAttachment(t *testing.T, f *fakeBackend, kind, name string, data []byte, external bool) Message {
	t.Helper()
	m, err := ParseGOGMessage(mimeMessage(t, []gmailPart{textPart("text/plain", "Your order is ready."), filePart(kind, name, data, external)}))
	if err != nil || len(m.Attachments) != 1 {
		t.Fatalf("fixture parse: %v", err)
	}
	f.messages[m.ID] = m
	f.attachmentData = map[string][]byte{m.ID + "/google-private-reference": data}
	return m
}

func TestAttachmentReadListAndDownload(t *testing.T) {
	for _, external := range []bool{false, true} {
		t.Run(map[bool]string{true: "external", false: "embedded"}[external], func(t *testing.T) {
			a, s, f := testAPI(t)
			_, raw := issue(t, s, DefaultTokenPolicy())
			content := []byte("item,quantity\nWidget,2\n")
			m := installAttachment(t, f, "text/csv", "order.csv", content, external)
			base := "/v1/messages/" + m.ID
			for _, endpoint := range []string{base, base + "/attachments"} {
				w := request(a, "GET", endpoint, raw, "", nil)
				wantStatus(t, w, 200)
				for _, expected := range []string{`"id":"part-0.1"`, `"filename":"order.csv"`, `"media_type":"text/csv"`, `"untrusted_content":true`} {
					if !strings.Contains(w.Body.String(), expected) {
						t.Errorf("missing attachment metadata %s", expected)
					}
				}
				for _, private := range []string{"google-private-reference", "Widget", "scanText", "charset", "loaded"} {
					if strings.Contains(w.Body.String(), private) {
						t.Errorf("metadata leaked %s", private)
					}
				}
			}
			w := request(a, "GET", base+"/attachments/part-0.1", raw, "", nil)
			wantStatus(t, w, 200)
			if !bytes.Equal(w.Body.Bytes(), content) || w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Mailgate-Untrusted-Content") != "true" {
				t.Fatal("download bytes or safety headers incorrect")
			}
			sum := sha256.Sum256(content)
			if w.Header().Get("X-Mailgate-SHA256") != hex.EncodeToString(sum[:]) {
				t.Fatal("digest mismatch")
			}
			kind, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
			if err != nil || kind != "attachment" || params["filename"] != "order.csv" {
				t.Fatal("unsafe content disposition")
			}
			if external && f.attachmentReads != 3 {
				t.Fatalf("download did not reuse inspected bytes: %d backend calls", f.attachmentReads)
			}
			f.page = SearchPage{IDs: []string{m.ID}}
			w = request(a, "POST", "/v1/messages/search", raw, `{"query":"order"}`, nil)
			wantStatus(t, w, 200)
			if !strings.Contains(w.Body.String(), m.ID) || strings.Contains(w.Body.String(), "attachments") || strings.Contains(w.Body.String(), "Widget") {
				t.Fatal("search metadata boundary changed")
			}
			events, _ := s.Events(context.Background(), 100)
			log := mustJSON(t, events)
			if strings.Contains(log, "Widget") || strings.Contains(log, raw) || strings.Contains(log, "google-private-reference") || !strings.Contains(log, "attachments.download") || !strings.Contains(log, "attachment_bytes") {
				t.Fatal("attachment audit omitted context or leaked private data")
			}
		})
	}
}

func TestAttachmentsPreserveWholeMessageFiltering(t *testing.T) {
	for _, tc := range []struct{ name, kind, filename, content, reason string }{
		{"binary", "application/pdf", "invoice.pdf", "%PDF uninspectable", "uninspectable_message"},
		{"sensitive-file", "text/plain", "note.txt", "Social Security number 123-45-6789", "identity_document"},
		{"sensitive-name", "text/plain", "password.txt", "ordinary", "authentication_secret"},
		{"disguised-binary", "text/plain", "note.txt", "hello\x00hidden", "uninspectable_message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, s, f := testAPI(t)
			_, raw := issue(t, s, DefaultTokenPolicy())
			m := installAttachment(t, f, tc.kind, tc.filename, []byte(tc.content), true)
			f.page = SearchPage{IDs: []string{m.ID}}
			w := request(a, "POST", "/v1/messages/search", raw, `{"query":"order"}`, nil)
			wantStatus(t, w, 200)
			if strings.TrimSpace(w.Body.String()) != `{"messages":[]}` {
				t.Fatal("protected attachment disclosed parent metadata")
			}
			for _, suffix := range []string{"", "/attachments", "/attachments/part-0.1"} {
				w = request(a, "GET", "/v1/messages/"+m.ID+suffix, raw, "", nil)
				wantStatus(t, w, 404)
				if strings.TrimSpace(w.Body.String()) != `{"error":"not_found"}` {
					t.Fatal("protected response disclosed attachment details")
				}
			}
			if (tc.name == "binary" || tc.name == "sensitive-name") && f.attachmentReads != 0 {
				t.Fatal("known-protected content fetched unnecessarily")
			}
			events, _ := s.Events(context.Background(), 100)
			if !strings.Contains(mustJSON(t, events), tc.reason) {
				t.Fatal("policy reason missing from audit")
			}
		})
	}
}

func TestFullReadAttachmentAndScopeRestrictions(t *testing.T) {
	a, s, f := testAPI(t)
	p := DefaultTokenPolicy()
	p.UnrestrictedRead = true
	p.Scopes = []string{ScopeRead}
	_, raw := issue(t, s, p)
	content := []byte{0, 1, 255, 4, 5}
	m := installAttachment(t, f, "application/pdf", "receipt.pdf", content, true)
	path := "/v1/messages/" + m.ID + "/attachments/part-0.1"
	w := request(a, "GET", path, raw, "", nil)
	wantStatus(t, w, 200)
	if !bytes.Equal(w.Body.Bytes(), content) {
		t.Fatal("full read download corrupted")
	}
	wantStatus(t, request(a, "POST", "/v1/messages/send", raw, `{}`, nil), 403)
	searchOnly := DefaultTokenPolicy()
	searchOnly.Scopes = []string{ScopeSearch}
	_, searchRaw := issue(t, s, searchOnly)
	wantStatus(t, request(a, "GET", path, searchRaw, "", nil), 403)
	wantStatus(t, request(a, "GET", path, "", "", nil), 401)
	restricted := DefaultTokenPolicy()
	restricted.AllowedLabelIDs = []string{"OTHER"}
	_, restrictedRaw := issue(t, s, restricted)
	installAttachment(t, f, "text/plain", "note.txt", []byte("ordinary"), true)
	before := f.attachmentReads
	wantStatus(t, request(a, "GET", path, restrictedRaw, "", nil), 404)
	if f.attachmentReads != before {
		t.Fatal("mailbox restrictions applied after fetching file")
	}
}

func TestAttachmentSizeQuotasAndFailures(t *testing.T) {
	for _, scenario := range []string{"daily-bytes", "read-quota", "too-large", "wrong-size", "missing", "backend"} {
		t.Run(scenario, func(t *testing.T) {
			a, s, f := testAPI(t)
			p := DefaultTokenPolicy()
			p.UnrestrictedRead = true
			if scenario == "read-quota" {
				p.ReadsPerDay = 1
			}
			_, raw := issue(t, s, p)
			m := installAttachment(t, f, "application/pdf", "invoice.pdf", []byte("abc"), true)
			path := "/v1/messages/" + m.ID + "/attachments/part-0.1"
			switch scenario {
			case "daily-bytes":
				a.config.AttachmentBytesPerDay = 5
				wantStatus(t, request(a, "GET", path, raw, "", nil), 200)
				wantStatus(t, request(a, "GET", path, raw, "", nil), 429)
				if f.attachmentReads != 1 {
					t.Fatal("byte quota checked after backend fetch")
				}
			case "read-quota":
				wantStatus(t, request(a, "GET", "/v1/messages/"+m.ID+"/attachments", raw, "", nil), 200)
				wantStatus(t, request(a, "GET", path, raw, "", nil), 429)
				if f.attachmentReads != 0 {
					t.Fatal("read quota bypass")
				}
			case "too-large":
				a.config.MaxAttachmentBytes = 2
				wantStatus(t, request(a, "GET", path, raw, "", nil), 413)
				if f.attachmentReads != 0 {
					t.Fatal("oversized attachment fetched")
				}
			case "wrong-size":
				f.attachmentData[m.ID+"/google-private-reference"] = []byte("different")
				wantStatus(t, request(a, "GET", path, raw, "", nil), 502)
			case "missing":
				f.attachmentErr = ErrNotFound
				wantStatus(t, request(a, "GET", path, raw, "", nil), 404)
			case "backend":
				f.attachmentErr = ErrBackend
				wantStatus(t, request(a, "GET", path, raw, "", nil), 502)
			}
		})
	}
}

func TestAttachmentRevocationAndPolicyChangeDuringFetch(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		a, s, f := testAPI(t)
		p := DefaultTokenPolicy()
		p.UnrestrictedRead = true
		token, raw := issue(t, s, p)
		m := installAttachment(t, f, "application/pdf", "invoice.pdf", []byte("must not be disclosed"), true)
		f.onAttachment = func() {
			var err error
			if revoke {
				err = s.Revoke(context.Background(), token.ID)
			} else {
				p.UnrestrictedRead = false
				err = s.UpdateToken(context.Background(), token.ID, token.Name, p, token.ExpiresAt)
			}
			if err != nil {
				t.Error(err)
			}
		}
		w := request(a, "GET", "/v1/messages/"+m.ID+"/attachments/part-0.1", raw, "", nil)
		want := 403
		if revoke {
			want = 401
		}
		wantStatus(t, w, want)
		if strings.Contains(w.Body.String(), "must not be disclosed") {
			t.Fatal("stale authorization disclosed attachment")
		}
	}
}

func TestAttachmentAuditFailureReleasesNoBytes(t *testing.T) {
	a, s, f := testAPI(t)
	p := DefaultTokenPolicy()
	p.UnrestrictedRead = true
	_, raw := issue(t, s, p)
	m := installAttachment(t, f, "application/pdf", "invoice.pdf", []byte("DO NOT RELEASE"), true)
	_, err := s.db.Exec(`CREATE TRIGGER reject_completed BEFORE INSERT ON audit WHEN NEW.action='request.completed' BEGIN SELECT RAISE(FAIL,'simulated audit failure'); END`)
	if err != nil {
		t.Fatal(err)
	}
	w := request(a, "GET", "/v1/messages/"+m.ID+"/attachments/part-0.1", raw, "", nil)
	wantStatus(t, w, 503)
	if strings.Contains(w.Body.String(), "DO NOT RELEASE") || w.Header().Get("Content-Disposition") != "" || w.Header().Get("X-Mailgate-SHA256") != "" {
		t.Fatal("failed audit leaked download")
	}
}

func TestAttachmentPathsAreBoundToCurrentParent(t *testing.T) {
	a, s, f := testAPI(t)
	p := DefaultTokenPolicy()
	p.UnrestrictedRead = true
	_, raw := issue(t, s, p)
	m := installAttachment(t, f, "application/pdf", "invoice.pdf", []byte("abc"), true)
	base := "/v1/messages/" + m.ID + "/attachments"
	for _, suffix := range []string{"/google-private-reference", "/part-0.2", "/--out=etc", "/../config", "/part-0.1/extra", "/%2fetc%2fpasswd"} {
		wantStatus(t, request(a, "GET", base+suffix, raw, "", nil), 404)
	}
	wantStatus(t, request(a, "GET", "/v1/messages/2234abcd/attachments/part-0.1", raw, "", nil), 404)
	wantStatus(t, request(a, "GET", base+"/part-0.1?out=/tmp/file", raw, "", nil), 400)
	wantStatus(t, request(a, "GET", base+"/part-0.1", raw, "", map[string]string{"Range": "bytes=0-1"}), 400)
	wantStatus(t, request(a, "POST", base, raw, `{}`, nil), 405)
	if f.attachmentReads != 0 {
		t.Fatal("unmatched attachment reference reached backend")
	}
}

func TestAttachmentMIMEAndFilenameBoundaries(t *testing.T) {
	p := filePart("text/plain", "../../résumé\r\nX-Evil: yes.txt", []byte("ordinary"), false)
	m, err := ParseGOGMessage(mimeMessage(t, []gmailPart{{MimeType: "multipart/mixed", Parts: []gmailPart{p}}}))
	if err != nil || len(m.Attachments) != 1 {
		t.Fatal("nested attachment missing", err)
	}
	a := m.Attachments[0]
	if a.ID != "part-0.0.0" || strings.ContainsAny(a.Filename, "/\\\r\n") || !a.loaded {
		t.Fatal("unsafe attachment representation")
	}
	data := mustJSON(t, m)
	if strings.Contains(data, "ordinary") || strings.Contains(data, "googleID") || strings.Contains(data, "loaded") {
		t.Fatal("internal data serialized")
	}
	for _, mutate := range []func(*gmailPart){
		func(p *gmailPart) { p.Body.Size = -1 },
		func(p *gmailPart) { p.Body.Data = "%%%%" },
		func(p *gmailPart) { p.Body.Size++ },
		func(p *gmailPart) { p.Body.AttachmentID = "--out=/etc/passwd" },
		func(p *gmailPart) { p.MimeType = "bad\r\nHeader: yes" },
		func(p *gmailPart) { p.Filename = strings.Repeat("x", 4097) },
	} {
		bad := p
		mutate(&bad)
		m, err := ParseGOGMessage(mimeMessage(t, []gmailPart{bad}))
		if err == nil && (!m.Uninspectable || len(m.Attachments) != 0) {
			t.Fatal("malformed attachment accepted")
		}
	}
	if text, ok := attachmentText([]byte("hello\x00binary"), ""); ok || text != "" {
		t.Fatal("binary labeled as text accepted")
	}
}

func TestGOGAttachmentBoundedCommand(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "args")
	g, _ := fakeGOG(t, "printf '%s\\n' \"$@\" > "+shellQuote(argsPath)+"\nprintf 'abc'")
	a := Attachment{googleID: "upstream-id", Size: 3}
	data, err := g.ReadAttachment(context.Background(), "1234abcd", a, 3)
	if err != nil || string(data) != "abc" {
		t.Fatal("attachment command failed", err)
	}
	raw, _ := os.ReadFile(argsPath)
	args := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, flag := range []string{"--readonly", "--gmail-no-send", "--enable-commands-exact=gmail.attachment", "--mailgate-stdout-max-bytes=3", "--account=owner@example.test"} {
		if !slices.Contains(args, flag) {
			t.Fatal("missing command boundary", flag)
		}
	}
	if args[len(args)-3] != "--" || args[len(args)-2] != "1234abcd" || args[len(args)-1] != "upstream-id" {
		t.Fatal("attachment identifiers parsed as flags")
	}
	if _, err := g.ReadAttachment(context.Background(), "1234abcd", a, 2); !errors.Is(err, ErrAttachmentTooLarge) {
		t.Fatal("size preflight missing")
	}
	g, _ = fakeGOG(t, "printf 'abcd'")
	if _, err := g.ReadAttachment(context.Background(), "1234abcd", a, 3); err == nil {
		t.Fatal("oversized stdout accepted")
	}
	g, _ = fakeGOG(t, "printf 'googleapi: Error 404: missing' >&2; exit 1")
	if _, err := g.ReadAttachment(context.Background(), "1234abcd", a, 3); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing attachment not recognized")
	}
}

type stalledDownloadWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
}

func (w *stalledDownloadWriter) Header() http.Header { return w.header }
func (w *stalledDownloadWriter) WriteHeader(int)     {}
func (w *stalledDownloadWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

func TestAttachmentKeepsConcurrencySlotWhileClientIsSlow(t *testing.T) {
	a, s, f := testAPI(t)
	a.slots = make(chan struct{}, 1)
	p := DefaultTokenPolicy()
	p.UnrestrictedRead = true
	_, raw := issue(t, s, p)
	m := installAttachment(t, f, "application/pdf", "invoice.pdf", []byte("abc"), true)
	w := &stalledDownloadWriter{header: http.Header{}, entered: make(chan struct{}), release: make(chan struct{})}
	r := httptest.NewRequest("GET", "https://mailgate.test/v1/messages/"+m.ID+"/attachments/part-0.1", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	done := make(chan struct{})
	go func() { defer close(done); a.ServeHTTP(w, r) }()
	select {
	case <-w.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("download did not reach writer")
	}
	wantStatus(t, request(a, "GET", "/healthz", "", "", nil), 503)
	close(w.release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("download did not finish")
	}
	wantStatus(t, request(a, "GET", "/healthz", "", "", nil), 200)
}

func TestAttachmentEmptyListsAndZeroByteFiles(t *testing.T) {
	a, s, f := testAPI(t)
	_, raw := issue(t, s, DefaultTokenPolicy())
	f.messages["1234abcd"] = Message{ID: "1234abcd", Subject: "Ordinary"}
	w := request(a, "GET", "/v1/messages/1234abcd/attachments", raw, "", nil)
	wantStatus(t, w, 200)
	if strings.TrimSpace(w.Body.String()) != `{"attachments":[]}` {
		t.Fatal("empty attachments must be an array")
	}
	m := installAttachment(t, f, "text/plain", "empty.txt", nil, false)
	w = request(a, "GET", "/v1/messages/"+m.ID+"/attachments/part-0.1", raw, "", nil)
	wantStatus(t, w, 200)
	if w.Body.Len() != 0 || w.Header().Get("Content-Length") != "0" {
		t.Fatal("empty file was not preserved")
	}
	var result map[string]any
	w = request(a, "GET", "/v1/messages/"+m.ID+"/attachments", raw, "", nil)
	if json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal("invalid metadata response")
	}
}

func TestAttachmentSiblingsAndCombinedInspection(t *testing.T) {
	a, s, f := testAPI(t)
	_, raw := issue(t, s, DefaultTokenPolicy())
	for _, parts := range [][]gmailPart{
		{textPart("text/plain", "Ordinary"), filePart("text/plain", "note.txt", []byte("ordinary text"), false), filePart("image/png", "signature.png", []byte{0, 1, 2}, false)},
		{textPart("text/plain", "social"), filePart("text/plain", "note.txt", []byte("security information"), false)},
	} {
		m, err := ParseGOGMessage(mimeMessage(t, parts))
		if err != nil {
			t.Fatal(err)
		}
		f.messages[m.ID] = m
		wantStatus(t, request(a, "GET", "/v1/messages/"+m.ID+"/attachments/part-0.1", raw, "", nil), 404)
	}
	parts := make([]gmailPart, 65)
	for n := range parts {
		parts[n] = filePart("text/plain", "empty.txt", nil, false)
	}
	if _, err := ParseGOGMessage(mimeMessage(t, parts)); err == nil {
		t.Fatal("oversized MIME attachment list silently truncated")
	}
}
