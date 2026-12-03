package legaldocuments_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAcceptedBy_NoAcceptancesReadsNeitherVersionsNorDocuments(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return([]record.LegalDocumentAcceptance{}, nil).Once()

	accepted, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
	require.NoError(t, err)
	assert.Empty(t, accepted)
}

func TestAcceptedBy_ReadsAcceptedVersionsInOneCallAndReturnsLatestFirst(t *testing.T) {
	published := time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	first := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	second := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	third := time.Date(2026, 10, 3, 9, 0, 0, 0, time.UTC)

	termsDoc := record.LegalDocument{ID: 7, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept}
	houseDoc := record.LegalDocument{ID: 8, ShortName: "house", Kind: record.LegalDocumentKindMustAccept,
		RetiredAt: sql.NullTime{Time: second, Valid: true}}
	otherDoc := record.LegalDocument{ID: 9, ShortName: "privacy", Kind: record.LegalDocumentKindForInformation}

	v71 := record.LegalDocumentVersion{ID: 71, PublishedAt: published, LegalDocumentID: 7, VersionNumber: 1, Title: "Terms"}
	v81 := record.LegalDocumentVersion{ID: 81, PublishedAt: published, LegalDocumentID: 8, VersionNumber: 1, Title: "House rules"}
	v72 := record.LegalDocumentVersion{ID: 72, PublishedAt: published, LegalDocumentID: 7, VersionNumber: 2, Title: "Terms, revised"}

	a1 := record.LegalDocumentAcceptance{ID: 1, AcceptedAt: first, UserID: 42, LegalDocumentVersionID: 71}
	a2 := record.LegalDocumentAcceptance{ID: 2, AcceptedAt: second, UserID: 42, LegalDocumentVersionID: 81}
	a3 := record.LegalDocumentAcceptance{ID: 3, AcceptedAt: third, UserID: 42, LegalDocumentVersionID: 72}

	database := datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return([]record.LegalDocumentAcceptance{a1, a2, a3}, nil).Once()
	database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71, 81, 72}).
		Return([]record.LegalDocumentVersion{v72, v71, v81}, nil).Once()
	database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).
		Return([]record.LegalDocument{termsDoc, houseDoc, otherDoc}, nil).Once()

	got, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
	require.NoError(t, err)
	assert.Equal(t, []legaldocuments.Accepted{
		{Acceptance: a3, Document: termsDoc, Version: v72},
		{Acceptance: a2, Document: houseDoc, Version: v81},
		{Acceptance: a1, Document: termsDoc, Version: v71},
	}, got)
}

func TestAcceptedBy_DeduplicatesVersionIDsBeforeQuerying(t *testing.T) {
	published := time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	doc := record.LegalDocument{ID: 7, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept}
	v71 := record.LegalDocumentVersion{ID: 71, PublishedAt: published, LegalDocumentID: 7, VersionNumber: 1, Title: "Terms"}
	a1 := record.LegalDocumentAcceptance{ID: 1, AcceptedAt: published, UserID: 42, LegalDocumentVersionID: 71}
	a2 := record.LegalDocumentAcceptance{ID: 2, AcceptedAt: published.Add(time.Hour), UserID: 42, LegalDocumentVersionID: 71}

	database := datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return([]record.LegalDocumentAcceptance{a1, a2}, nil).Once()
	database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71}).
		Return([]record.LegalDocumentVersion{v71}, nil).Once()
	database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).
		Return([]record.LegalDocument{doc}, nil).Once()

	got, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
	require.NoError(t, err)
	assert.Equal(t, []legaldocuments.Accepted{
		{Acceptance: a2, Document: doc, Version: v71},
		{Acceptance: a1, Document: doc, Version: v71},
	}, got)
}

func TestAcceptedBy_Errors(t *testing.T) {
	failure := errors.New("db down")
	acceptance := record.LegalDocumentAcceptance{ID: 1, UserID: 42, LegalDocumentVersionID: 71}
	version := record.LegalDocumentVersion{ID: 71, LegalDocumentID: 7, VersionNumber: 1, Title: "Terms"}

	t.Run("acceptances read fails", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return(nil, failure).Once()

		_, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
		require.ErrorIs(t, err, failure)
	})

	t.Run("versions read fails", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return([]record.LegalDocumentAcceptance{acceptance}, nil).Once()
		database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71}).
			Return(nil, failure).Once()

		_, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
		require.ErrorIs(t, err, failure)
	})

	t.Run("documents read fails", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return([]record.LegalDocumentAcceptance{acceptance}, nil).Once()
		database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71}).
			Return([]record.LegalDocumentVersion{version}, nil).Once()
		database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).
			Return(nil, failure).Once()

		_, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
		require.ErrorIs(t, err, failure)
	})

	t.Run("an accepted version is missing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return([]record.LegalDocumentAcceptance{acceptance}, nil).Once()
		database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71}).
			Return([]record.LegalDocumentVersion{}, nil).Once()

		_, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
		require.Error(t, err)
	})

	t.Run("an accepted version's document is missing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().GetLegalDocumentAcceptancesByUserID(mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return([]record.LegalDocumentAcceptance{acceptance}, nil).Once()
		database.EXPECT().GetLegalDocumentVersionsByIDs(mock.Anything, (*sql.Tx)(nil), []int64{71}).
			Return([]record.LegalDocumentVersion{version}, nil).Once()
		database.EXPECT().GetAllLegalDocuments(mock.Anything, (*sql.Tx)(nil)).
			Return([]record.LegalDocument{}, nil).Once()

		_, err := legaldocuments.AcceptedBy(context.Background(), database, 42)
		require.Error(t, err)
	})
}
