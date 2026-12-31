package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The admin API's brands end to end (#810 decision 5) with their kit's choices (#813 decision 10):
// the seven operations, their refusals, what they store, read back through the data layer, and the
// audit events they record.

const (
	brandsPath      = "/api/v1/admin/brands"
	brandThemesPath = "/api/v1/admin/brand-themes"
)

func brandPath(id int64, suffix string) string {
	return brandsPath + "/" + strconv.FormatInt(id, 10) + suffix
}

// brandCall sends one admin API request and answers its status, its JSON body and its request id.
func brandCall(t *testing.T, accessToken, method, path string, body any) (int, map[string]any, string) {
	t.Helper()
	resp, requestID := sendAdmin(t, accessToken, method, path, body)
	defer func() { _ = resp.Body.Close() }()
	var answer map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&answer)
	return resp.StatusCode, answer, requestID
}

func brandName(prefix string) string {
	return prefix + " " + fake.LetterN(10)
}

// brandBody is a brand create's body: fields, with the kit's three required choices a brand nobody
// has changed holds for each fields leaves out.
func brandBody(fields map[string]any) map[string]any {
	body := map[string]any{"corners": "rounded", "font": "system-ui", "backgroundFit": "cover"}
	for key, value := range fields {
		body[key] = value
	}
	return body
}

// brandPutBody is a complete brand update representation (#1318), with empty defaults for fields
// that fields leaves out.
func brandPutBody(fields map[string]any) map[string]any {
	body := map[string]any{
		"corners":       "rounded",
		"font":          "system-ui",
		"backgroundFit": "cover",
		"hideAppName":   false,
		"palette":       nil,
		"logo":          nil,
		"darkLogo":      nil,
		"favicon":       nil,
		"background":    nil,
		"regularFont":   nil,
		"boldFont":      nil,
		"footerLinks":   []any{},
		"supportEmail":  "",
		"supportUrl":    "",
		"supportPhone":  "",
		"customCss":     "",
	}
	for key, value := range fields {
		body[key] = value
	}
	return body
}

// keepDefaultBrand puts back, when the test ends, the default brand the test started with, then
// deletes every brand the test created over the API. UpdateSettings never writes the pointer, so
// restoreSettings cannot put it back.
func keepDefaultBrand(t *testing.T) (defaultID int64, created *[]int64) {
	t.Helper()
	ctx := context.Background()
	current, err := database.GetDefaultBrand(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, current, "the installation has a default brand")
	ids := &[]int64{}
	t.Cleanup(func() {
		assert.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			if _, err := database.MakeBrandDefault(ctx, tx, current.ID); err != nil {
				return err
			}
			for _, id := range *ids {
				if _, err := database.DeleteBrand(ctx, tx, id); err != nil && !errors.Is(err, data.ErrBrandNotFound) {
					return err
				}
			}
			return nil
		}), "unable to put the default brand back")
	})
	return current.ID, ids
}

// createBrandOverAPI creates a brand and answers its id, which keepDefaultBrand's cleanup deletes.
func createBrandOverAPI(t *testing.T, accessToken string, created *[]int64, name, appearance, theme string) int64 {
	t.Helper()
	status, body, _ := brandCall(t, accessToken, http.MethodPost, brandsPath,
		brandBody(map[string]any{"name": name, "appearance": appearance, "theme": theme}))
	require.Equal(t, http.StatusCreated, status, "create: %v", body)
	id := int64(body["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, id)
	return id
}

// assertBrandReadsAsCreated checks that a read answers what the create did. The create answers the
// timestamps it stamped; MySQL, PostgreSQL and SQL Server store them rounded to the microsecond, so
// a read answers them within a microsecond of the create's.
func assertBrandReadsAsCreated(t *testing.T, created, read map[string]any) {
	t.Helper()
	for _, field := range []string{"createdAt", "updatedAt"} {
		createdAt, err := time.Parse(time.RFC3339Nano, created[field].(string))
		require.NoError(t, err, "the create's %s", field)
		readAt, err := time.Parse(time.RFC3339Nano, read[field].(string))
		require.NoError(t, err, "the read's %s", field)
		assert.WithinDuration(t, createdAt, readAt, time.Microsecond,
			"a read answers the create's %s to the microsecond", field)
	}
	without := func(brand map[string]any) map[string]any {
		rest := map[string]any{}
		for key, value := range brand {
			if key != "createdAt" && key != "updatedAt" {
				rest[key] = value
			}
		}
		return rest
	}
	assert.Equal(t, without(created), without(read), "a read answers what the create did")
}

func TestAPIBrands_CreateReadUpdateAndDelete(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	_, created := keepDefaultBrand(t)
	ctx := context.Background()
	name := brandName("Acme")

	status, body, _ := brandCall(t, accessToken, http.MethodPost, brandsPath,
		map[string]any{"name": "  " + name + "  ", "appearance": "dark", "theme": "plum",
			"corners": "pill", "font": "geometric", "backgroundFit": "tile", "hideAppName": true})
	require.Equal(t, http.StatusCreated, status, "create: %v", body)
	brand := body["brand"].(map[string]any)
	id := int64(brand["id"].(float64))
	*created = append(*created, id)
	assert.Equal(t, name, brand["name"])
	assert.Equal(t, "dark", brand["appearance"])
	assert.Equal(t, "plum", brand["theme"])
	assert.Equal(t, "pill", brand["corners"])
	assert.Equal(t, "geometric", brand["font"])
	assert.Equal(t, "tile", brand["backgroundFit"])
	assert.Equal(t, true, brand["hideAppName"])
	assert.Equal(t, false, brand["isDefault"])
	assert.InDelta(t, 0, brand["clientCount"], 0, "a new brand draws no client")
	assert.NotNil(t, brand["createdAt"])
	assert.NotNil(t, brand["updatedAt"])

	stored, err := database.GetBrandByID(ctx, nil, id)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, name, stored.Name)
	assert.Equal(t, "dark", string(stored.Appearance))
	assert.Equal(t, "plum", stored.Theme)
	assert.Equal(t, "pill", string(stored.Corners))
	assert.Equal(t, "geometric", string(stored.Font))
	assert.Equal(t, "tile", string(stored.BackgroundFit))
	assert.True(t, stored.HideAppName)

	status, body, _ = brandCall(t, accessToken, http.MethodGet, brandPath(id, ""), nil)
	require.Equal(t, http.StatusOK, status)
	read := body["brand"].(map[string]any)
	assertBrandReadsAsCreated(t, brand, read)

	// A brand read and written back is unchanged.
	status, body, _ = brandCall(t, accessToken, http.MethodPut, brandPath(id, ""), read)
	require.Equal(t, http.StatusOK, status, "write back: %v", body)
	rewritten, err := database.GetBrandByID(ctx, nil, id)
	require.NoError(t, err)
	rewritten.UpdatedAt = stored.UpdatedAt
	assert.Equal(t, stored, rewritten, "a brand read and written back is unchanged")

	// Leaving a required field out on PUT is refused and saves nothing (#1318).
	renamed := brandName("Zest")
	status, body, _ = brandCall(t, accessToken, http.MethodPut, brandPath(id, ""),
		map[string]any{"name": renamed, "appearance": "light", "theme": "high-contrast",
			"corners": "square", "font": "serif", "backgroundFit": "contain"})
	require.Equal(t, http.StatusBadRequest, status, "omitted hideAppName: %v", body)
	assert.Equal(t, "VALIDATION_ERROR", body["error_code"])
	assert.Equal(t, "/hideAppName", body["error_field"])
	unchanged, err := database.GetBrandByID(ctx, nil, id)
	require.NoError(t, err)
	assert.Equal(t, name, unchanged.Name)
	assert.True(t, unchanged.HideAppName, "nothing saved on refused PUT")

	// Sending the full representation with explicit hideAppName: false replaces every field.
	status, body, _ = brandCall(t, accessToken, http.MethodPut, brandPath(id, ""),
		brandPutBody(map[string]any{"name": renamed, "appearance": "light", "theme": "high-contrast",
			"corners": "square", "font": "serif", "backgroundFit": "contain", "hideAppName": false}))
	require.Equal(t, http.StatusOK, status, "update: %v", body)
	assert.Equal(t, renamed, body["brand"].(map[string]any)["name"])
	assert.Equal(t, "square", body["brand"].(map[string]any)["corners"])
	assert.Equal(t, false, body["brand"].(map[string]any)["hideAppName"])
	stored, err = database.GetBrandByID(ctx, nil, id)
	require.NoError(t, err)
	assert.Equal(t, renamed, stored.Name)
	assert.Equal(t, "light", string(stored.Appearance))
	assert.Equal(t, "high-contrast", stored.Theme)
	assert.Equal(t, "square", string(stored.Corners))
	assert.Equal(t, "serif", string(stored.Font))
	assert.Equal(t, "contain", string(stored.BackgroundFit))
	assert.False(t, stored.HideAppName)

	status, body, _ = brandCall(t, accessToken, http.MethodDelete, brandPath(id, ""), nil)
	require.Equal(t, http.StatusOK, status, "delete: %v", body)
	assert.Equal(t, true, body["success"])
	stored, err = database.GetBrandByID(ctx, nil, id)
	require.NoError(t, err)
	assert.Nil(t, stored)

	status, body, _ = brandCall(t, accessToken, http.MethodGet, brandPath(id, ""), nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "NOT_FOUND", body["error_code"])
	status, _, _ = brandCall(t, accessToken, http.MethodPut, brandPath(id, ""),
		brandPutBody(map[string]any{"name": renamed, "appearance": "light", "theme": "plum"}))
	assert.Equal(t, http.StatusNotFound, status)
	status, _, _ = brandCall(t, accessToken, http.MethodDelete, brandPath(id, ""), nil)
	assert.Equal(t, http.StatusNotFound, status)
	status, _, _ = brandCall(t, accessToken, http.MethodPost, brandPath(id, "/make-default"), nil)
	assert.Equal(t, http.StatusNotFound, status)
}

func TestAPIBrands_TheListIsSortedByNameWithTheDefaultMarked(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	defaultID, created := keepDefaultBrand(t)
	suffix := fake.LetterN(10)
	zest := createBrandOverAPI(t, accessToken, created, "zz list "+suffix, "auto", "guava")
	acme := createBrandOverAPI(t, accessToken, created, "AA list "+suffix, "light", "coconut")

	status, body, _ := brandCall(t, accessToken, http.MethodGet, brandsPath, nil)
	require.Equal(t, http.StatusOK, status)

	var names []string
	position := map[int64]int{}
	var defaults []int64
	for i, b := range body["brands"].([]any) {
		brand := b.(map[string]any)
		id := int64(brand["id"].(float64))
		names = append(names, brand["name"].(string))
		position[id] = i
		if brand["isDefault"] == true {
			defaults = append(defaults, id)
		}
	}
	for i := 1; i < len(names); i++ {
		assert.LessOrEqual(t, names[i-1], names[i], "the list is sorted by name")
	}
	assert.Less(t, position[acme], position[zest], "AA comes before zz, though it was created after")
	assert.Equal(t, []int64{defaultID}, defaults, "exactly the default is marked")
}

func TestAPIBrands_Refusals(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	defaultID, created := keepDefaultBrand(t)
	taken := createBrandOverAPI(t, accessToken, created, brandName("Taken"), "auto", "blueberry")
	other := createBrandOverAPI(t, accessToken, created, brandName("Other"), "auto", "blueberry")
	takenName := func() string {
		brand, err := database.GetBrandByID(context.Background(), nil, taken)
		require.NoError(t, err)
		return brand.Name
	}()

	valid := func(edit func(map[string]any)) map[string]any {
		body := brandBody(map[string]any{"name": brandName("New"), "appearance": "auto", "theme": "avocado"})
		edit(body)
		return body
	}
	validPut := func(edit func(map[string]any)) map[string]any {
		body := brandPutBody(map[string]any{"name": brandName("New"), "appearance": "auto", "theme": "avocado"})
		edit(body)
		return body
	}
	refusals := []struct {
		name     string
		edit     func(map[string]any)
		code     string
		putCode  string
		putField string
	}{
		{"no name", func(b map[string]any) { b["name"] = "   " }, "handler.brand.name_required", "", ""},
		{"61 characters", func(b map[string]any) { b["name"] = strings.Repeat("b", 61) }, "handler.brand.name_too_long", "", ""},
		{"an angle bracket", func(b map[string]any) { b["name"] = "<script>" }, "handler.brand.name_angle_brackets", "", ""},
		{"a name another brand holds", func(b map[string]any) { b["name"] = takenName }, "handler.brand.name_in_use", "", ""},
		{"a name another brand holds, with spaces around it", func(b map[string]any) { b["name"] = " " + takenName + " " }, "handler.brand.name_in_use", "", ""},
		{"no appearance", func(b map[string]any) { delete(b, "appearance") }, "handler.brand.appearance_invalid", "VALIDATION_ERROR", "/appearance"},
		{"an unknown appearance", func(b map[string]any) { b["appearance"] = "sepia" }, "handler.brand.appearance_invalid", "", ""},
		{"no theme", func(b map[string]any) { delete(b, "theme") }, "handler.brand.theme_invalid", "VALIDATION_ERROR", "/theme"},
		{"an unknown theme", func(b map[string]any) { b["theme"] = "graphite" }, "handler.brand.theme_invalid", "", ""},
		{"no corners", func(b map[string]any) { delete(b, "corners") }, "handler.brand.corners_invalid", "VALIDATION_ERROR", "/corners"},
		{"unknown corners", func(b map[string]any) { b["corners"] = "round" }, "handler.brand.corners_invalid", "", ""},
		{"no font", func(b map[string]any) { delete(b, "font") }, "handler.brand.font_invalid", "VALIDATION_ERROR", "/font"},
		{"an unknown font", func(b map[string]any) { b["font"] = "Comic Sans" }, "handler.brand.font_invalid", "", ""},
		{"no background fit", func(b map[string]any) { delete(b, "backgroundFit") }, "handler.brand.background_fit_invalid", "VALIDATION_ERROR", "/backgroundFit"},
		{"an unknown background fit", func(b map[string]any) { b["backgroundFit"] = "stretch" }, "handler.brand.background_fit_invalid", "", ""},
		{"the uploaded font with no font file", func(b map[string]any) { b["font"] = "uploaded" }, "handler.brand.uploaded_font_regular_required", "", ""},
	}
	for _, c := range refusals {
		t.Run("create: "+c.name, func(t *testing.T) {
			status, body, _ := brandCall(t, accessToken, http.MethodPost, brandsPath, valid(c.edit))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, c.code, body["error_code"])
		})
		t.Run("update: "+c.name, func(t *testing.T) {
			status, body, _ := brandCall(t, accessToken, http.MethodPut, brandPath(other, ""), validPut(c.edit))
			assert.Equal(t, http.StatusBadRequest, status)
			wantCode := c.code
			if c.putCode != "" {
				wantCode = c.putCode
			}
			assert.Equal(t, wantCode, body["error_code"])
			if c.putField != "" {
				assert.Equal(t, c.putField, body["error_field"])
			}
		})
	}

	// The English sentences, as the catalog says them.
	_, body, _ := brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[1].edit))
	assert.Equal(t, "The name cannot exceed a maximum length of 60 characters.", body["error_description"])
	_, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[3].edit))
	assert.Equal(t, "Another brand already uses this name.", body["error_description"])
	_, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[9].edit))
	assert.Equal(t, "Choose square, rounded or pill corners.", body["error_description"])
	_, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[11].edit))
	assert.Equal(t, "Choose one of the system font families, or the uploaded font.", body["error_description"])
	_, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[13].edit))
	assert.Equal(t, "Choose cover, contain or tile for the background image.", body["error_description"])
	_, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, valid(refusals[15].edit))
	assert.Equal(t, "Upload a regular font file to use the uploaded font.", body["error_description"])

	// Sixty characters are taken.
	status, body, _ := brandCall(t, accessToken, http.MethodPut, brandPath(other, ""),
		brandPutBody(map[string]any{"name": strings.Repeat("ü", 50) + fake.LetterN(10), "appearance": "dark", "theme": "tangerine"}))
	assert.Equal(t, http.StatusOK, status, "60 characters: %v", body)

	// The default brand cannot be deleted, and stays.
	status, body, _ = brandCall(t, accessToken, http.MethodDelete, brandPath(defaultID, ""), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "handler.brand.default_delete_not_allowed", body["error_code"])
	assert.Equal(t, "The default brand cannot be deleted. Make another brand the default first.", body["error_description"])
	still, err := database.GetDefaultBrand(context.Background(), nil)
	require.NoError(t, err)
	require.NotNil(t, still)
	assert.Equal(t, defaultID, still.ID)

	// A malformed id and a body that is not JSON.
	status, body, _ = brandCall(t, accessToken, http.MethodGet, brandsPath+"/abc", nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "VALIDATION_ERROR", body["error_code"])
	status, body, _ = brandCall(t, accessToken, http.MethodPost, brandsPath, "not an object")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "INVALID_REQUEST_BODY", body["error_code"])
}

func TestAPIBrands_MakeDefault(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	previousID, created := keepDefaultBrand(t)
	id := createBrandOverAPI(t, accessToken, created, brandName("Next"), "dark", "avocado")

	status, body, _ := brandCall(t, accessToken, http.MethodPost, brandPath(id, "/make-default"), nil)
	require.Equal(t, http.StatusOK, status, "make default: %v", body)
	assert.Equal(t, id, int64(body["brand"].(map[string]any)["id"].(float64)))
	assert.Equal(t, true, body["brand"].(map[string]any)["isDefault"])

	current, err := database.GetDefaultBrand(context.Background(), nil)
	require.NoError(t, err)
	require.NotNil(t, current)
	assert.Equal(t, id, current.ID, "the settings row points at the brand")

	status, body, _ = brandCall(t, accessToken, http.MethodGet, brandPath(previousID, ""), nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, false, body["brand"].(map[string]any)["isDefault"], "the brand it replaced is no longer the default")

	// Already the default: answered unchanged.
	status, body, _ = brandCall(t, accessToken, http.MethodPost, brandPath(id, "/make-default"), nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, body["brand"].(map[string]any)["isDefault"])

	// Now it is the default, it cannot be deleted; the one it replaced can be read and is kept.
	status, body, _ = brandCall(t, accessToken, http.MethodDelete, brandPath(id, ""), nil)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "handler.brand.default_delete_not_allowed", body["error_code"])

	status, body, _ = brandCall(t, accessToken, http.MethodPost, brandPath(999999999, "/make-default"), nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "NOT_FOUND", body["error_code"])
	current, err = database.GetDefaultBrand(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, id, current.ID, "an unknown brand moves nothing")
}

func TestAPIBrands_ChangesAreAudited(t *testing.T) {
	requireDatabaseAuditLogs(t)
	accessToken, caller := createAdminClientWithToken(t)
	who := caller.ClientIdentifier
	previousID, created := keepDefaultBrand(t)
	previous, err := database.GetBrandByID(context.Background(), nil, previousID)
	require.NoError(t, err)

	name := brandName("Audit")
	resp, requestID := sendAdmin(t, accessToken, http.MethodPost, brandsPath,
		brandBody(map[string]any{"name": name, "appearance": "auto", "theme": "guava"}))
	var answer map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&answer))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id := int64(answer["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, id)
	assert.Equal(t, []map[string]any{{"brand_id": float64(id), "brand_name": name, "logged_in_user": who}},
		auditRows(t, accessToken, "created_brand", requestID))

	renamed := brandName("Audited")
	_, _, requestID = brandCall(t, accessToken, http.MethodPut, brandPath(id, ""),
		brandPutBody(map[string]any{"name": renamed, "appearance": "dark", "theme": "coconut",
			"corners": "square", "font": "rounded", "backgroundFit": "contain", "hideAppName": true}))
	assert.Equal(t, []map[string]any{{"brand_id": float64(id), "brand_name": renamed, "appearance": "dark",
		"theme": "coconut", "corners": "square", "font": "rounded", "background_fit": "contain",
		"hide_app_name": true, "logged_in_user": who}},
		auditRows(t, accessToken, "updated_brand", requestID))

	_, _, requestID = brandCall(t, accessToken, http.MethodPost, brandPath(id, "/make-default"), nil)
	assert.Equal(t, []map[string]any{{"brand_id": float64(id), "brand_name": renamed,
		"old_brand_id": float64(previousID), "old_brand_name": previous.Name, "logged_in_user": who}},
		auditRows(t, accessToken, "updated_default_brand", requestID))

	// A make-default that changes nothing, and a refused deletion, record nothing.
	_, _, requestID = brandCall(t, accessToken, http.MethodPost, brandPath(id, "/make-default"), nil)
	assert.Empty(t, auditRows(t, accessToken, "updated_default_brand", requestID))
	status, _, requestID := brandCall(t, accessToken, http.MethodDelete, brandPath(id, ""), nil)
	require.Equal(t, http.StatusBadRequest, status)
	assert.Empty(t, auditRows(t, accessToken, "deleted_brand", requestID))

	// Put the default back, then delete the brand.
	status, _, _ = brandCall(t, accessToken, http.MethodPost, brandPath(previousID, "/make-default"), nil)
	require.Equal(t, http.StatusOK, status)
	_, _, requestID = brandCall(t, accessToken, http.MethodDelete, brandPath(id, ""), nil)
	assert.Equal(t, []map[string]any{{"brand_id": float64(id), "brand_name": renamed, "client_count": float64(0),
		"logged_in_user": who}},
		auditRows(t, accessToken, "deleted_brand", requestID))
}

func TestAPIBrandThemes_ListsTheEightPresetsInDisplayOrder(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	status, body, _ := brandCall(t, accessToken, http.MethodGet, brandThemesPath, nil)
	require.Equal(t, http.StatusOK, status)

	var keys []string
	themes := map[string]map[string]any{}
	for _, raw := range body["brandThemes"].([]any) {
		theme := raw.(map[string]any)
		key := theme["key"].(string)
		keys = append(keys, key)
		themes[key] = theme
		assert.Len(t, theme["light"], 23, key)
		assert.Len(t, theme["dark"], 23, key)
	}
	assert.Equal(t, []string{"blueberry", "blackberry", "avocado", "plum", "tangerine", "guava", "coconut", "high-contrast"}, keys)
	assert.Equal(t, "#a84d08", themes["tangerine"]["light"].(map[string]any)["focus"])
	assert.Equal(t, "#7fd3a0", themes["avocado"]["dark"].(map[string]any)["brand"])
	assert.Equal(t, "#0037a6", themes["high-contrast"]["light"].(map[string]any)["brand"])
}

func TestAPIBrands_TheSettingsDomainsScopes(t *testing.T) {
	manageToken, _ := createAdminClientWithToken(t)
	_, created := keepDefaultBrand(t)
	id := createBrandOverAPI(t, manageToken, created, brandName("Scopes"), "auto", "plum")
	resp, _ := uploadBrandAsset(t, manageToken, "favicon", createTestPNGImage(48, 48))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	asset := decodeBrandAsset(t, resp)

	reads := []string{brandsPath, brandPath(id, ""), brandThemesPath, brandAssetsPath + strconv.FormatInt(asset.ID, 10)}
	// An upload with no file reaches its handler only past the scope check, so each of the four
	// stores nothing whichever token sends it.
	writes := []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, brandsPath, map[string]any{"name": "", "appearance": "auto", "theme": "plum"}},
		{http.MethodPut, brandPath(id, ""), map[string]any{"name": "", "appearance": "auto", "theme": "plum"}},
		{http.MethodPost, brandPath(999999999, "/make-default"), nil},
		{http.MethodDelete, brandPath(999999999, ""), nil},
		{http.MethodPost, brandAssetsPath + "logo", nil},
		{http.MethodPost, brandAssetsPath + "favicon", nil},
		{http.MethodPost, brandAssetsPath + "background", nil},
		{http.MethodPost, brandAssetsPath + "font", nil},
	}

	for _, c := range []struct {
		permission string
		read       int
		write      bool
	}{
		{builtin.AdminReadPermissionIdentifier, http.StatusOK, false},
		{builtin.ManageUsersPermissionIdentifier, http.StatusForbidden, false},
		{builtin.ManageClientsPermissionIdentifier, http.StatusForbidden, false},
		{builtin.ManageSettingsPermissionIdentifier, http.StatusOK, true},
	} {
		t.Run(c.permission, func(t *testing.T) {
			token, client := createClientWithGranularScope(t, c.permission)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

			for _, path := range reads {
				status, _, _ := brandCall(t, token, http.MethodGet, path, nil)
				assert.Equalf(t, c.read, status, "GET %s", path)
			}
			for _, w := range writes {
				status, body, _ := brandCall(t, token, w.method, w.path, w.body)
				if c.write {
					assert.NotEqualf(t, http.StatusForbidden, status, "%s %s reaches its handler: %v", w.method, w.path, body)
				} else {
					assert.Equalf(t, http.StatusForbidden, status, "%s %s", w.method, w.path)
					assert.Equalf(t, "INSUFFICIENT_SCOPE", body["error_code"], "%s %s", w.method, w.path)
				}
			}
		})
	}

	t.Run("no token", func(t *testing.T) {
		for _, path := range reads {
			req, err := http.NewRequest(http.MethodGet, appConfig.AuthServer.BaseURL+path, nil)
			require.NoError(t, err)
			resp, err := createHTTPClient(t).Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equalf(t, http.StatusUnauthorized, resp.StatusCode, "GET %s", path)
		}
	})
}
