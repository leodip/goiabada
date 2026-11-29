package i18n

// Key is a template argument naming a catalog key, rendered from the catalog of the sentence it
// fills, with no arguments of its own. It passes a value each language chooses, such as an example
// phone number, from where the reader's language is not known: a LocalizedError's arguments are
// fixed when it is built, and it is rendered in the reader's language only at the response (#667).
// The value it renders is then substituted as any string is, isolated in a right-to-left sentence.
type Key string

// renderedKeys answers data with each Key value rendered from l's catalog, or data itself when it
// holds none. data itself is never changed, since a caller may render it again in another language.
func (l *translator) renderedKeys(data map[string]any) map[string]any {
	var out map[string]any
	for k, v := range data {
		key, ok := v.(Key)
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]any, len(data))
			for name, value := range data {
				out[name] = value
			}
		}
		out[k] = l.render(string(key), nil)
	}
	if out == nil {
		return data
	}
	return out
}
