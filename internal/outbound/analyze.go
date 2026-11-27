package outbound

import "fmt"

// Analysis is everything the panel shows about one outbound found in an
// input: the parsed settings for the edit form, the problems found, the core
// that will run it, and its rendered forms.
type Analysis struct {
	Kind    Kind              `json:"kind"`
	Source  string            `json:"source,omitempty"`
	Error   string            `json:"error,omitempty"`
	Spec    *Spec             `json:"spec,omitempty"`
	Engine  Engine            `json:"engine,omitempty"`
	Issues  []Issue           `json:"issues,omitempty"`
	Xray    map[string]any    `json:"xray,omitempty"`
	Singbox *SingboxObject    `json:"singbox,omitempty"`
	Link    string            `json:"link,omitempty"`
	Notes   map[string]string `json:"notes,omitempty"`
}

// Analyze parses input like ParseAll and fills in validation, the chosen
// engine and the rendered configs for each outbound. Tags are out-1, out-2, ...
func Analyze(input string) []Analysis {
	var out []Analysis
	for i, it := range ParseAll(input) {
		a := Analysis{Kind: it.Kind, Source: it.Source, Error: it.Error, Spec: it.Spec}
		if s := it.Spec; s != nil {
			notes := map[string]string{}
			tag := fmt.Sprintf("out-%d", i+1)
			a.Issues = s.Validate()
			if e, err := s.SelectEngine(); err == nil {
				a.Engine = e
			}
			if x, err := s.ToXray(tag); err == nil {
				a.Xray = x
			} else {
				notes["xray"] = err.Error()
			}
			if sb, err := s.ToSingbox(tag); err == nil {
				a.Singbox = sb
			} else {
				notes["singbox"] = err.Error()
			}
			if l, err := s.ToLink(); err == nil {
				a.Link = l
			}
			if len(notes) > 0 {
				a.Notes = notes
			}
		}
		out = append(out, a)
	}
	return out
}
