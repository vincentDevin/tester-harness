package detgaps

// Accessors used only to check the embedded dataset.

func Source() string { return data.Source }

func Covered(technique string) bool {
	_, ok := Lookup(technique)
	return ok
}
