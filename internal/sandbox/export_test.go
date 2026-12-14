package sandbox

func NewBindingRegistry() *BindingRegistry {
	return &BindingRegistry{m: make(map[string]*Binding)}
}
