package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"path"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxAttachmentInspectionBytes = 1 << 20

var (
	attachmentIDPattern       = regexp.MustCompile(`^part-0(?:\.[0-9]{1,3}){0,32}$`)
	googleAttachmentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func isAttachmentPart(p gmailPart) bool {
	if p.Filename != "" || p.Body.AttachmentID != "" {
		return true
	}
	for _, header := range p.Headers {
		if strings.EqualFold(header.Name, "Content-Disposition") {
			kind, _, _ := mime.ParseMediaType(header.Value)
			if kind == "attachment" {
				return true
			}
		}
	}
	kind := strings.ToLower(p.MimeType)
	return kind != "text/plain" && kind != "text/html" && !strings.HasPrefix(kind, "multipart/") && (p.Body.Data != "" || p.Body.Size > 0)
}

func safeAttachmentFilename(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, ""))
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return "attachment.bin"
	}
	return clipText(name, 180)
}

func parseAttachment(p gmailPart, position string) (Attachment, error) {
	a := Attachment{ID: "part-" + position, Size: p.Body.Size, googleID: p.Body.AttachmentID, Untrusted: true}
	if !attachmentIDPattern.MatchString(a.ID) || a.Size < 0 || len(p.Parts) != 0 || len(p.Filename) > 4096 || !utf8.ValidString(p.Filename) {
		return a, ErrBackend
	}
	if a.googleID != "" && (len(a.googleID) > 4096 || !googleAttachmentIDPattern.MatchString(a.googleID) || p.Body.Data != "") {
		return a, ErrBackend
	}
	kind, params, err := mime.ParseMediaType(p.MimeType)
	if err != nil || len(kind) > 128 || !strings.Contains(kind, "/") {
		return a, ErrBackend
	}
	a.MediaType, a.charset = strings.ToLower(kind), strings.ToLower(params["charset"])
	for _, header := range p.Headers {
		switch strings.ToLower(header.Name) {
		case "content-type":
			declared, values, err := mime.ParseMediaType(header.Value)
			if err != nil || !strings.EqualFold(declared, kind) {
				return a, ErrBackend
			}
			a.charset = strings.ToLower(values["charset"])
		case "content-disposition":
			disposition, _, err := mime.ParseMediaType(header.Value)
			if err != nil {
				return a, ErrBackend
			}
			a.Inline = strings.EqualFold(disposition, "inline")
		case "content-id":
			a.Inline = true
		}
	}
	decodedName, err := new(mime.WordDecoder).DecodeHeader(p.Filename)
	if err != nil {
		return a, ErrBackend
	}
	a.scanName = decodedName
	a.Filename = safeAttachmentFilename(decodedName)
	if a.googleID == "" {
		if len(p.Body.Data) > base64.URLEncoding.EncodedLen(8<<20) {
			return a, ErrBackend
		}
		a.data, err = base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(p.Body.Data, "="))
		if err != nil || len(a.data) != a.Size {
			return a, ErrBackend
		}
		a.loaded = true
	}
	return a, nil
}

func inspectableAttachment(a Attachment) bool {
	if a.charset != "" && a.charset != "utf-8" && a.charset != "us-ascii" {
		return false
	}
	switch a.MediaType {
	case "text/plain", "text/csv", "application/json":
		return true
	default:
		return false
	}
}

func attachmentText(data []byte, charset string) (string, bool) {
	if len(data) > maxAttachmentInspectionBytes || !utf8.Valid(data) {
		return "", false
	}
	for _, r := range string(data) {
		if (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') || (charset == "us-ascii" && r > 127) {
			return "", false
		}
	}
	return string(data), true
}

// Inspection uses the same whole-message policy for search, read, listing, and
// downloads. An uninspectable sibling cannot be bypassed by requesting a safe file.
func (a *API) inspectMessage(ctx context.Context, m Message, t Token) (Message, string, error) {
	if reason := a.inspector.messageTextAndScope(m, t.Policy); reason != "" {
		return m, reason, nil
	}
	if t.Policy.UnrestrictedRead {
		return m, "", nil
	}
	if len(m.Attachments) > 8 {
		return m, "uninspectable_message", nil
	}
	total := 0
	for _, attachment := range m.Attachments {
		if !inspectableAttachment(attachment) || attachment.Size < 0 || attachment.Size > min(a.config.MaxAttachmentBytes, maxAttachmentInspectionBytes)-total {
			return m, "uninspectable_message", nil
		}
		total += attachment.Size
	}
	m.Attachments = append([]Attachment(nil), m.Attachments...)
	for index := range m.Attachments {
		attachment := &m.Attachments[index]
		if err := a.loadAttachment(ctx, m.ID, attachment, t); err != nil {
			return m, "", err
		}
		var ok bool
		attachment.scanText, ok = attachmentText(attachment.data, attachment.charset)
		if !ok {
			return m, "uninspectable_message", nil
		}
		attachment.inspected = true
		if reason := a.inspector.Check(attachment.scanText); reason != "" {
			return m, reason, nil
		}
	}
	return m, a.inspector.Message(m, t.Policy), nil
}

func (a *API) loadAttachment(ctx context.Context, messageID string, attachment *Attachment, t Token) error {
	if attachment.Size < 0 {
		return ErrBackend
	}
	if attachment.Size > a.config.MaxAttachmentBytes {
		return ErrAttachmentTooLarge
	}
	if !attachment.charged {
		if err := a.store.TakeQuota(ctx, "attachment_bytes:"+t.ID, 24*time.Hour, max(1, attachment.Size), a.config.AttachmentBytesPerDay); err != nil {
			return err
		}
		attachment.charged = true
	}
	if !attachment.loaded {
		backend, ok := a.backend.(AttachmentBackend)
		if !ok {
			return ErrBackend
		}
		data, err := backend.ReadAttachment(ctx, messageID, *attachment, max(1, attachment.Size))
		if err != nil {
			return err
		}
		attachment.data, attachment.loaded = data, true
	}
	if len(attachment.data) != attachment.Size || len(attachment.data) > a.config.MaxAttachmentBytes {
		return ErrBackend
	}
	return nil
}

func attachmentFailure(err error) response {
	switch {
	case errors.Is(err, ErrQuota):
		return quotaFailure(err)
	case errors.Is(err, ErrNotFound):
		return failure(404, "not_found")
	case errors.Is(err, ErrAttachmentTooLarge):
		return failure(413, "attachment_too_large")
	default:
		return failure(502, "mail_backend_unavailable")
	}
}

func (a *API) attachments(r *http.Request, t Token) response {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/messages/"), "/")
	if (len(parts) != 2 && len(parts) != 3) || !messageIDPattern.MatchString(parts[0]) || parts[1] != "attachments" || (len(parts) == 3 && !attachmentIDPattern.MatchString(parts[2])) {
		return failure(404, "not_found")
	}
	if r.Header.Get("Range") != "" {
		return failure(400, "ranges_not_supported")
	}
	m, result := a.readMessage(r, t, parts[0])
	if result.status != 200 {
		if result.reason != "" {
			result.details["trigger"] = "attachment"
			if len(parts) == 3 {
				result.details["attachment_id"] = parts[2]
			}
		}
		return result
	}
	if len(parts) == 2 {
		attachments := m.Attachments
		if attachments == nil {
			attachments = []Attachment{}
		}
		result.body = map[string]any{"attachments": attachments}
		result.details["attachment_count"] = len(attachments)
		return result
	}
	for _, attachment := range m.Attachments {
		if attachment.ID != parts[2] {
			continue
		}
		if err := a.loadAttachment(r.Context(), m.ID, &attachment, t); err != nil {
			return attachmentFailure(err)
		}
		// A large download must not keep using a permission revoked while Google
		// was responding. Reject changes rather than guessing which are narrower.
		current, err := a.store.Authenticate(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			if errors.Is(err, ErrDenied) {
				return failure(401, "unauthorized")
			}
			return failure(503, "unavailable")
		}
		if !reflect.DeepEqual(current.Policy, t.Policy) {
			return failure(403, "permission_changed")
		}
		sum := sha256.Sum256(attachment.data)
		result.body = nil
		result.download = &attachmentDownload{data: attachment.data, filename: safeAttachmentFilename(attachment.Filename), sha256: hex.EncodeToString(sum[:])}
		result.details["attachment_id"] = attachment.ID
		result.details["attachment_bytes"] = len(attachment.data)
		return result
	}
	return failure(404, "not_found")
}

type attachmentDownload struct {
	data     []byte
	filename string
	sha256   string
}
