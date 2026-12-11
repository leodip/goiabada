// brand-preview.js draws the brand editor's preview (#811): a sample sign-in card in each mode,
// light and dark, restyled at once from the theme the form holds, before it is saved. The page
// hands it every listed theme's light and dark palette in the brand-palettes data block. Each
// sample is given its own mode's 23 color tokens, the panel shadow and color-scheme that mode has
// on a real page, set on the sample alone through the CSSOM, so the editor around it keeps the
// console's own brand and the page carries no style attribute. A form holding a theme the list
// lacks, as a refused form drawn again can, is previewed in the first listed theme, as its
// Appearance cards are drawn.
//
// The appearance decides which sample shows: Light and Dark their one sample, with the Light/Dark
// switch hidden, and Automatic, or a form holding no appearance it knows, the sample the switch
// names. One sentence beside the preview says which applies. The switch sits outside the form, so
// it is never submitted. The samples are drawn hidden, so neither shows in the console's own
// colors before this script has styled it.
//
// Each sample also takes the corners and the font family the form holds (#813), from what the page
// hands it for each in the brand-kit-styles data block, the values the auth server's stylesheet sets:
// a shape's two radius tokens and a family's --font-sans, which ui.css reads on the sample as :root
// reads them on a real page. Rounded and System UI, today's look, are handed nothing, so the sample
// keeps the console's own tokens, which are ui.css's; so does a value the page hands nothing for, as a
// refused form drawn again can hold.
//
// The sample draws the kit's files too (#813), as the form's slots hold them, each slot's asset id and
// URL in two hidden fields, which brand-assets.js fills as a file is uploaded and empties as it is
// removed, telling the page with an input event: the logo of each sample's mode above the app name,
// the dark logo in the dark one, or the logo while there is none, and the name hidden beside a logo
// while the switch hides it; the background image behind the card at the fit the form holds, as the
// page hands each fit's layout, over the canvas; and the uploaded font, declared in the page under the
// family its list names first, with the weights the page hands for two files, and none while another
// family is chosen or no regular file is there. Its list is set whatever the files, as the other
// families' are: without them it falls back to System UI, as the saved brand is drawn. The favicon has
// no place on a sign-in card: its field shows it.
//
// Under its card the sample draws the brand's footer (#814 decision 12) as the form's footer fields
// hold it, each value trimmed as the form sends it: the rows' links in order, an empty row none, each
// label in the language of the console page being viewed, the one its html element's lang names, where
// the row has one, else the row's label, by the rule the auth server's pages pick a label by; then
// "Need help?" with the address and the number as themselves, the number without the separators the
// auth server stores it without, and "Support page" for the URL. Links are plain text, since the sample
// is inert, and every value is set as text. A form with no link and no contact draws no footer, and the
// footer is on the panel while the brand has a background image.
//
// The three Appearance cards' swatches are redrawn in the chosen theme too, from the same
// palettes: each names the modes it shows, one SVG per mode in order, and each shape the token its
// fill or border is drawn from. The colors are set as attributes, as the server draws them. The
// theme cards' swatches each show their own theme and are left alone.
//
// The Custom card (#815 decisions 6 and 7) is drawn from the Colors section's fields, each mode's
// from its column, read as the form holds them: an entered color is drawn at once as it is typed or
// picked in its well, with no request, since each is a token itself. A basic palette's other 19 fields
// hold the worked-out colors brand-palette.js writes there from the console's answer, telling the page
// with an input event, so they are drawn the same way. A value that is not # and six hexadecimal
// digits is never set on a sample: the sample keeps the color it was drawn in. Editing a field
// switches the preview to that field's mode under Automatic, so the change is seen; under Light or
// Dark the appearance decides the one sample. The Custom card's swatch shows the palette being
// edited, whichever theme is picked.
//
// Each sample holds two views (#815 decision 10), and the Sign-in/Messages switch on the preview's
// heading line decides which shows in the sample shown, whatever the theme and the appearance: the
// sign-in card with the brand's footer under it, or the Messages card, which draws the tones and
// states the sign-in card does not, and no footer. The switch starts on the sign-in view and sits
// outside the form, so it is never submitted. Picking a view, or a mode, keeps the other.
//
// A browser restoring the form, as on Back, fires no input, so all of it is drawn again on every
// pageshow.

const brandPalettes = JSON.parse(document.getElementById("brand-palettes").textContent);
const brandKitStyles = JSON.parse(document.getElementById("brand-kit-styles").textContent);
const brandPreviewStateBlock = document.getElementById("brand-preview-state");
const brandPreviewState = brandPreviewStateBlock ? JSON.parse(brandPreviewStateBlock.textContent) : null;

// The panel shadow ui.css gives each mode, which the token palettes do not carry.
const samplePanelShadows = {
  light: "0 1px 2px rgb(16 24 40 / 0.05), 0 1px 3px rgb(16 24 40 / 0.08)",
  dark: "0 1px 2px rgb(0 0 0 / 0.4)",
};

// customColors answers the palettes the Colors section's fields hold, each field by the mode and
// the token its id names, each value that is a color in lower case, and nothing for any other; or
// null for a page with no Colors section (falling back to brandPreviewState in read-only mode).
function customColors() {
  if (!document.getElementById("brand-palette")) {
    if (brandPreviewState && brandPreviewState.custom) {
      return {
        key: "custom",
        light: brandPreviewState.custom.light || {},
        dark: brandPreviewState.custom.dark || {},
      };
    }
    return null;
  }
  const colors = { key: "custom", light: {}, dark: {} };
  for (const field of document.querySelectorAll("input[data-palette-value]")) {
    const named = /^palette-(light|dark)-([a-z-]+)$/.exec(field.id);
    const value = field.value.trim();
    if (named && /^#[0-9a-fA-F]{6}$/.test(value)) {
      colors[named[1]][named[2]] = value.toLowerCase();
    }
  }
  return colors;
}

// chosenTheme answers the palettes of the theme the form holds: Custom's from the Colors section,
// and a built-in theme's from the list, or the first listed theme's for a theme the list lacks.
function chosenTheme(custom) {
  const checked = document.querySelector('input[name="theme"]:checked');
  const key = checked ? checked.value : (brandPreviewState ? brandPreviewState.theme : "");
  if (key === "custom" && custom) {
    return custom;
  }
  return brandPalettes.find(function (theme) { return theme.key === key; }) || brandPalettes[0];
}

// chosenAppearance answers the appearance the form holds, auto when it holds none: a refused
// form drawn again with an appearance it does not offer checks no card.
function chosenAppearance() {
  const checked = document.querySelector('input[name="appearance"]:checked');
  if (checked) {
    return checked.value;
  }
  if (!document.querySelector('input[name="appearance"]') && brandPreviewState && brandPreviewState.appearance) {
    return brandPreviewState.appearance;
  }
  return "auto";
}

// handed answers what the page hands for key in styles, or undefined when it hands nothing, a key
// every object answers, such as constructor, included.
function handed(styles, key) {
  return styles && Object.prototype.hasOwnProperty.call(styles, key) ? styles[key] : undefined;
}

// chosenRadii answers the radii of the corner shape the form holds, undefined for one that sets none.
function chosenRadii() {
  const checked = document.querySelector('input[name="corners"]:checked');
  const key = checked ? checked.value : (!document.querySelector('input[name="corners"]') && brandPreviewState ? brandPreviewState.corners : "");
  return handed(brandKitStyles.corners, key);
}

// chosenFontStack answers the font-family list of the family the form holds, undefined for one that
// sets none.
function chosenFontStack() {
  const select = document.getElementById("font");
  const key = select ? select.value : (brandPreviewState ? brandPreviewState.font : "");
  return handed(brandKitStyles.fonts, key);
}

// slotUrl answers the URL of the file the form's slot holds, or "" for an empty slot: one whose id
// field is empty holds nothing, whatever its URL field holds.
function slotUrl(slot) {
  const id = document.querySelector('input[type="hidden"][name="' + slot + '"]');
  const url = document.querySelector('input[type="hidden"][name="' + slot + 'Url"]');
  if (id || url) {
    return id && url && id.value ? url.value : "";
  }
  return (brandPreviewState && brandPreviewState.slots && brandPreviewState.slots[slot]) || "";
}

// chosenBackground answers the layout of the fit the form holds, or cover's for a fit the page hands
// nothing for, as the auth server lays it out.
function chosenBackground() {
  const checked = document.querySelector('input[name="backgroundFit"]:checked');
  const key = checked ? checked.value : (!document.querySelector('input[name="backgroundFit"]') && brandPreviewState ? brandPreviewState.backgroundFit : "");
  return handed(brandKitStyles.backgrounds, key) || handed(brandKitStyles.backgrounds, "cover") || {};
}

// cssUrl is url() naming address, as a CSS string.
function cssUrl(address) {
  return "url(" + JSON.stringify(address) + ")";
}

// The stylesheet the uploaded font's faces are declared in, adopted by the page when a face is first
// declared, and the files they were declared from.
let fontSheet = null;
let declaredFiles = "";

// fontFaceRule is the @font-face rule of an uploaded font file, as the auth server's stylesheet
// declares it: for the weights in weight, or for every weight when weight is empty. A rule with no
// weight gives a variable font its own weight range and a static one the browser's synthesized bold,
// as the saved brand draws them (#813 decision 7). A FontFace cannot say that: one without a weight
// is pinned to normal, and Firefox and Safari refuse "auto".
function fontFaceRule(family, url, weight) {
  return "@font-face {\n" +
    "  font-family: " + family + ";\n" +
    "  src: " + cssUrl(url) + ' format("woff2");\n' +
    (weight ? "  font-weight: " + weight + ";\n" : "") +
    "  font-display: swap;\n" +
    "}\n";
}

// declareUploadedFont declares the uploaded font's faces from its regular and bold files, or none for
// no regular file, replacing the ones declared before. A browser loads a face once text asks for its
// family, so a face declared costs nothing until the sample draws it.
function declareUploadedFont(regular, bold) {
  const files = regular ? regular + "\n" + bold : "";
  if (files === declaredFiles || typeof CSSStyleSheet !== "function" || !("adoptedStyleSheets" in document)) {
    return;
  }
  declaredFiles = files;
  if (!fontSheet) {
    if (!regular) {
      return;
    }
    fontSheet = new CSSStyleSheet();
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, fontSheet];
  }
  const family = brandKitStyles.uploadedFamily;
  const weights = brandKitStyles.fontWeights || {};
  let rules = "";
  if (regular && bold) {
    rules = fontFaceRule(family, regular, weights.regular) + fontFaceRule(family, bold, weights.bold);
  } else if (regular) {
    rules = fontFaceRule(family, regular, "");
  }
  fontSheet.replaceSync(rules);
}

// drawLogo puts the logo at url in a sample's logo box above the app name, or empties the box for
// none, and hides the name beside a logo while the switch hides it.
function drawLogo(sample, url, hideName) {
  const box = sample.querySelector(".auth-logo");
  if (box) {
    let image = box.querySelector("img");
    if (url) {
      if (!image) {
        image = document.createElement("img");
        image.setAttribute("alt", "");
        box.appendChild(image);
      }
      if (image.getAttribute("src") !== url) {
        image.setAttribute("src", url);
      }
    } else if (image) {
      image.remove();
    }
    box.hidden = !url;
  }
  const name = sample.querySelector(".auth-brand");
  if (name) {
    name.hidden = Boolean(url) && hideName;
  }
}

// setOrRemove sets a property on a sample's style, or takes it off when there is no value.
function setOrRemove(style, property, value) {
  if (typeof value === "string" && value !== "") {
    style.setProperty(property, value);
  } else {
    style.removeProperty(property);
  }
}

// fieldValue answers what the form's field with that id holds, trimmed, or "" for a field it lacks.
function fieldValue(id) {
  const field = document.getElementById(id);
  return field ? field.value.trim() : "";
}

// footerLabels answers the label each footer row is drawn with on a page written in lang, in the rows'
// order, a row with no label to draw left out: the row's label in lang where it has one, else its own
// label, as the auth server's FooterLinkLabel picks it.
function footerLabels(lang) {
  if (!document.getElementById("footerLinks-0-label") && brandPreviewState && brandPreviewState.footer && Array.isArray(brandPreviewState.footer.links)) {
    const labels = [];
    for (const link of brandPreviewState.footer.links) {
      const label = (lang && link.labels && link.labels[lang]) || link.label || "";
      if (label.trim()) {
        labels.push(label.trim());
      }
    }
    return labels;
  }
  const labels = [];
  for (let row = 0; document.getElementById("footerLinks-" + row + "-label"); row++) {
    const prefix = "footerLinks-" + row + "-";
    const label = (lang && fieldValue(prefix + "labels-" + lang)) || fieldValue(prefix + "label");
    if (label) {
      labels.push(label);
    }
  }
  return labels;
}

// supportFieldValue reads a support contact field from the form when drawn, or from brandPreviewState.
function supportFieldValue(id, key) {
  const field = document.getElementById(id);
  if (field) {
    return field.value.trim();
  }
  return (brandPreviewState && brandPreviewState.footer && brandPreviewState.footer[key]) || "";
}

// storedPhone answers a phone number as the auth server stores it: without the spaces, hyphens, dots
// and parentheses it is typed with.
function storedPhone(typed) {
  return typed.replace(/[ .()-]/g, "");
}

// drawFooter draws a sample's footer from the form's footer fields: the links' labels, the contact
// values, and the panel while the brand has a background image; and hides it while the view it
// belongs to, the sign-in card's, is not shown.
function drawFooter(sample, footer, shown) {
  const box = sample.querySelector("[data-brand-sample-footer]");
  if (!box) {
    return;
  }
  const list = box.querySelector(".brand-footer-links");
  if (list) {
    list.replaceChildren(...footer.labels.map(function (label) {
      const item = document.createElement("li");
      const text = document.createElement("span");
      text.setAttribute("class", "brand-footer-link");
      // A label in any script is isolated, as the auth server's footer draws it (#936).
      const isolated = document.createElement("bdi");
      isolated.textContent = label;
      text.appendChild(isolated);
      item.appendChild(text);
      return item;
    }));
    list.hidden = footer.labels.length === 0;
  }
  const contact = box.querySelector(".brand-footer-contact");
  const values = { email: footer.email, phone: footer.phone, url: footer.url };
  for (const kind of Object.keys(values)) {
    const value = box.querySelector('[data-brand-sample-contact="' + kind + '"]');
    if (value) {
      if (kind !== "url") {
        value.textContent = values[kind];
      }
      value.hidden = !values[kind];
    }
  }
  const hasContact = Boolean(footer.email || footer.phone || footer.url);
  if (contact) {
    contact.hidden = !hasContact;
  }
  box.classList.toggle("brand-footer-panel", footer.panel);
  box.hidden = !shown || (footer.labels.length === 0 && !hasContact);
}

// previewMode answers the mode the switch is on, light unless it is on dark.
function previewMode() {
  const checked = document.querySelector('input[name="brandPreviewMode"]:checked');
  return checked && checked.value === "dark" ? "dark" : "light";
}

// previewView answers the view the Sign-in/Messages switch is on, signin unless it is on messages.
function previewView() {
  const checked = document.querySelector('input[name="brandPreviewView"]:checked');
  return checked && checked.value === "messages" ? "messages" : "signin";
}

// drawSwatch gives each shape of one swatch SVG its token's color in palette.
function drawSwatch(svg, palette) {
  for (const shape of svg.querySelectorAll("[data-fill]")) {
    const fill = palette[shape.dataset.fill];
    if (fill !== undefined) {
      shape.setAttribute("fill", fill);
    }
  }
  for (const shape of svg.querySelectorAll("[data-stroke]")) {
    const stroke = palette[shape.dataset.stroke];
    if (stroke !== undefined) {
      shape.setAttribute("stroke", stroke);
    }
  }
}

function drawAppearanceSwatches(theme) {
  for (const swatch of document.querySelectorAll("[data-appearance-swatch]")) {
    const modes = swatch.dataset.appearanceSwatch.split(" ");
    const svgs = swatch.querySelectorAll("svg");
    for (let i = 0; i < svgs.length && i < modes.length; i++) {
      drawSwatch(svgs[i], theme[modes[i] === "dark" ? "dark" : "light"] || {});
    }
  }
}

// drawCustomSwatch draws the Custom card's swatch, its light SVG then its dark one, in the palette
// being edited.
function drawCustomSwatch(custom) {
  for (const swatch of document.querySelectorAll("[data-custom-swatch]")) {
    const svgs = swatch.querySelectorAll("svg");
    if (svgs[0]) {
      drawSwatch(svgs[0], custom.light);
    }
    if (svgs[1]) {
      drawSwatch(svgs[1], custom.dark);
    }
  }
}

// followEditedMode puts the switch on the mode of the Colors section's field an edit was made in,
// typed or picked in its well, under Automatic, the one appearance the switch decides for.
function followEditedMode(target) {
  if (!target || !target.hasAttribute || !(target.hasAttribute("data-palette-value") || target.hasAttribute("data-palette-well"))) {
    return;
  }
  const named = /^palette-(light|dark)-/.exec(target.id);
  const choice = named && chosenAppearance() === "auto"
    ? document.querySelector('input[name="brandPreviewMode"][value="' + named[1] + '"]')
    : null;
  if (choice) {
    choice.checked = true;
  }
}

function drawPreview() {
  const custom = customColors();
  const theme = chosenTheme(custom);
  if (!theme) {
    return;
  }
  const appearance = chosenAppearance();
  const mode = appearance === "auto" ? previewMode() : appearance;
  const view = previewView();
  const radii = chosenRadii() || {};
  const fontStack = chosenFontStack();
  const font = document.getElementById("font");
  const fontChoice = font ? font.value : (brandPreviewState ? brandPreviewState.font : "");
  declareUploadedFont(fontChoice === "uploaded" ? slotUrl("regularFont") : "", slotUrl("boldFont"));
  const logo = slotUrl("logo");
  const darkLogo = slotUrl("darkLogo") || logo;
  const switchOn = document.getElementById("hideAppName");
  const hideName = switchOn ? Boolean(switchOn.checked) : Boolean(brandPreviewState && brandPreviewState.hideAppName);
  const background = slotUrl("background");
  const layout = background ? chosenBackground() : {};
  const footer = {
    labels: footerLabels(document.documentElement.lang),
    email: supportFieldValue("supportEmail", "email"),
    phone: storedPhone(supportFieldValue("supportPhone", "phone")),
    url: supportFieldValue("supportUrl", "url"),
    panel: Boolean(background),
  };
  for (const sample of document.querySelectorAll("[data-brand-sample]")) {
    const sampleMode = sample.dataset.brandSample === "dark" ? "dark" : "light";
    const palette = theme[sampleMode] || {};
    for (const token of Object.keys(palette)) {
      sample.style.setProperty("--color-" + token, palette[token]);
    }
    sample.style.setProperty("--shadow-panel", samplePanelShadows[sampleMode]);
    sample.style.setProperty("color-scheme", sampleMode);
    setOrRemove(sample.style, "--radius-control", radii.control);
    setOrRemove(sample.style, "--radius-panel", radii.panel);
    setOrRemove(sample.style, "--font-sans", fontStack);
    setOrRemove(sample.style, "background-image", background ? cssUrl(background) : undefined);
    setOrRemove(sample.style, "background-size", layout.size);
    setOrRemove(sample.style, "background-position", layout.position);
    setOrRemove(sample.style, "background-repeat", layout.repeat);
    drawLogo(sample, sampleMode === "dark" ? darkLogo : logo, hideName);
    for (const card of sample.querySelectorAll("[data-brand-sample-view]")) {
      card.hidden = card.dataset.brandSampleView !== view;
    }
    drawFooter(sample, footer, view === "signin");
    sample.hidden = sampleMode !== mode;
  }
  const modeSwitch = document.querySelector(".brand-preview-switch");
  if (modeSwitch) {
    modeSwitch.hidden = appearance !== "auto";
  }
  for (const note of document.querySelectorAll("[data-brand-preview-note]")) {
    note.hidden = note.dataset.brandPreviewNote !== appearance;
  }
  drawAppearanceSwatches(theme);
  if (custom) {
    drawCustomSwatch(custom);
  }
}

drawPreview();
document.addEventListener("input", function (event) {
  followEditedMode(event.target);
  drawPreview();
});
window.addEventListener("pageshow", drawPreview);
