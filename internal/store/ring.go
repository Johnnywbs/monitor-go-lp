// Package store guarda o estado atual, o histórico de verificações e os
// alertas, e distribui eventos para o painel web.
package store

// Ring é um buffer circular genérico de tamanho fixo: quando enche,
// o item mais antigo é sobrescrito. Usa genéricos (Go 1.18+).
type Ring[T any] struct {
	buf  []T
	next int
	full bool
}

// NewRing cria um buffer com capacidade n (mínimo 1).
func NewRing[T any](n int) *Ring[T] {
	return &Ring[T]{buf: make([]T, max(n, 1))}
}

// Push adiciona um item.
func (r *Ring[T]) Push(v T) {
	r.buf[r.next] = v
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

// Len devolve a quantidade de itens armazenados.
func (r *Ring[T]) Len() int {
	if r.full {
		return len(r.buf)
	}
	return r.next
}

// Items devolve uma cópia dos itens, do mais antigo para o mais novo.
func (r *Ring[T]) Items() []T {
	if !r.full {
		return append(make([]T, 0, r.next), r.buf[:r.next]...) // nunca nil: vira [] no JSON
	}
	out := make([]T, 0, len(r.buf))
	out = append(out, r.buf[r.next:]...)
	return append(out, r.buf[:r.next]...)
}

// Newest devolve um ponteiro para o item mais recente (para atualizá-lo).
func (r *Ring[T]) Newest() (*T, bool) {
	if r.Len() == 0 {
		return nil, false
	}
	i := (r.next - 1 + len(r.buf)) % len(r.buf)
	return &r.buf[i], true
}
