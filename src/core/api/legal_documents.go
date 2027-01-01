package api

import "time"

// The admin API's legal documents (#622): privacy notices and terms of use, drafted, then published
// as numbered versions, in the settings domain.

// LegalDocumentResponse is a legal document as listed: what stays the same across its versions,
// and its current version's number, title and publish date. A never-published document has
// currentVersion 0, no publishedAt, and its draft's title. AppliesTo is all_apps or selected_apps;
// ClientIDs are the apps a document set to selected apps lists, never null, and empty for all apps.
// A document set to selected apps with no client ids applies to nobody.
type LegalDocumentResponse struct {
	ID             int64      `json:"id"`
	CreatedAt      *time.Time `json:"createdAt"`
	UpdatedAt      *time.Time `json:"updatedAt"`
	ShortName      string     `json:"shortName"`
	Kind           string     `json:"kind"`
	Title          string     `json:"title"`
	CurrentVersion int        `json:"currentVersion"`
	PublishedAt    *time.Time `json:"publishedAt"`
	HasDraft       bool       `json:"hasDraft"`
	Retired        bool       `json:"retired"`
	RetiredAt      *time.Time `json:"retiredAt"`
	AppliesTo      string     `json:"appliesTo"`
	ClientIDs      []int64    `json:"clientIds"`
}

// LegalDocumentDraftResponse is a document's one unpublished draft. HTML is the Markdown rendered
// by the renderer the public page uses, populated on document reads
// (GET /api/v1/admin/legal-documents/{id}) when the draft has text and omitted on write answers
// (#1127 decision 17).
type LegalDocumentDraftResponse struct {
	Title    string `json:"title"`
	Markdown string `json:"markdown"`
	HTML     string `json:"html,omitempty"`
}

// LegalDocumentVersionSummaryResponse is one published version, as a document's versions list
// shows it.
type LegalDocumentVersionSummaryResponse struct {
	Version     int        `json:"version"`
	Title       string     `json:"title"`
	PublishedAt *time.Time `json:"publishedAt"`
}

// LegalDocumentVersionResponse is one published version with its text. HTML is the Markdown
// rendered by the renderer the public page uses (#1127 decision 17).
type LegalDocumentVersionResponse struct {
	Version     int        `json:"version"`
	Title       string     `json:"title"`
	Markdown    string     `json:"markdown"`
	HTML        string     `json:"html"`
	PublishedAt *time.Time `json:"publishedAt"`
}

type GetLegalDocumentsResponse struct {
	LegalDocuments []LegalDocumentResponse `json:"legalDocuments"`
}

// LegalDocumentDetailResponse is one document with its draft, null when it has none, and its
// versions, the first first. Every operation on one document answers it.
type LegalDocumentDetailResponse struct {
	LegalDocument LegalDocumentResponse                 `json:"legalDocument"`
	Draft         *LegalDocumentDraftResponse           `json:"draft"`
	Versions      []LegalDocumentVersionSummaryResponse `json:"versions"`
}

type GetLegalDocumentVersionResponse struct {
	LegalDocument LegalDocumentResponse        `json:"legalDocument"`
	Version       LegalDocumentVersionResponse `json:"version"`
}

// CreateLegalDocumentRequest creates a document holding a draft. Its kind is fixed from then on.
type CreateLegalDocumentRequest struct {
	Kind      string `json:"kind"`
	ShortName string `json:"shortName"`
	Title     string `json:"title"`
	Markdown  string `json:"markdown"`
}

// SaveLegalDocumentDraftRequest replaces the document's draft, or starts one. ShortName empty
// keeps the document's short name; another one is taken only until the first publish.
type SaveLegalDocumentDraftRequest struct {
	ShortName string `json:"shortName" put:"optional"`
	Title     string `json:"title" put:"required"`
	Markdown  string `json:"markdown" put:"required"`
}

// PreviewLegalDocumentRequest is Markdown to render as a published page would.
type PreviewLegalDocumentRequest struct {
	Markdown string `json:"markdown"`
}

type PreviewLegalDocumentResponse struct {
	HTML string `json:"html"`
}

// UpdateLegalDocumentAppsRequest sets a document's Applies to: all_apps, or selected_apps with the
// client ids it applies to, which all_apps leaves empty. It replaces the whole list as a list save
// does: ExpectedClientIDs is the list as the caller last read it, [] when it was empty, and a
// stored list that differs from it refuses the save.
type UpdateLegalDocumentAppsRequest struct {
	AppliesTo         string  `json:"appliesTo" put:"required"`
	ClientIDs         []int64 `json:"clientIds" put:"conditional"`
	ExpectedClientIDs []int64 `json:"expectedClientIds" put:"required"`
}

// GetClientLegalDocumentsResponse is the client and the documents that apply to it: every document
// not retired that applies to all apps or lists the client, published or not, in id order.
type GetClientLegalDocumentsResponse struct {
	Client         ClientResponse          `json:"client"`
	LegalDocuments []LegalDocumentResponse `json:"legalDocuments"`
}

// LegalDocumentAcceptanceResponse is one published version of a legal document a user accepted, and
// when: the document's id and short name, the version's number, title and publish date, whether the
// document is retired, and the absolute URL of the version's public page on the auth server. URL is
// null for a retired document, whose pages all answer "not found"; the admin console still opens the
// version's text through the admin API.
type LegalDocumentAcceptanceResponse struct {
	ID              int64      `json:"id"`
	AcceptedAt      *time.Time `json:"acceptedAt"`
	LegalDocumentID int64      `json:"legalDocumentId"`
	ShortName       string     `json:"shortName"`
	Version         int        `json:"version"`
	Title           string     `json:"title"`
	PublishedAt     *time.Time `json:"publishedAt"`
	Retired         bool       `json:"retired"`
	URL             *string    `json:"url"`
}

// GetLegalDocumentAcceptancesResponse is every version a user accepted, the latest acceptance first.
// The account API answers it for the caller, and the admin API for one user.
type GetLegalDocumentAcceptancesResponse struct {
	Acceptances []LegalDocumentAcceptanceResponse `json:"acceptances"`
}
