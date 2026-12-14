package knowledge

import (
	"encoding/json"
	"time"
)

type KnowledgeItem struct {
	ID        string    `json:"id"`
	Category  string    `json:"category"`
	Title     string    `json:"title"`
	FilePath  string    `json:"filePath"`
	Content   string    `json:"content"`
	Source    string    `json:"source"`
	SourceURL string    `json:"sourceUrl"`
	FetchedAt time.Time `json:"fetchedAt"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (k *KnowledgeItem) MarshalJSON() ([]byte, error) {
	type Alias KnowledgeItem
	aux := &struct {
		*Alias
		FetchedAt string `json:"fetchedAt"`
		CreatedAt string `json:"createdAt"`
		UpdatedAt string `json:"updatedAt"`
	}{
		Alias: (*Alias)(k),
	}

	if k.FetchedAt.IsZero() {
		aux.FetchedAt = ""
	} else {
		aux.FetchedAt = k.FetchedAt.Format(time.RFC3339)
	}

	if k.CreatedAt.IsZero() {
		aux.CreatedAt = ""
	} else {
		aux.CreatedAt = k.CreatedAt.Format(time.RFC3339)
	}

	if k.UpdatedAt.IsZero() {
		aux.UpdatedAt = ""
	} else {
		aux.UpdatedAt = k.UpdatedAt.Format(time.RFC3339)
	}

	return json.Marshal(aux)
}

type KnowledgeChunk struct {
	ID         string    `json:"id"`
	ItemID     string    `json:"itemId"`
	ChunkIndex int       `json:"chunkIndex"`
	ChunkText  string    `json:"chunkText"`
	Embedding  []float32 `json:"-"`
	CreatedAt  time.Time `json:"createdAt"`
}

type RetrievalResult struct {
	Chunk      *KnowledgeChunk `json:"chunk"`
	Item       *KnowledgeItem  `json:"item"`
	Similarity float64         `json:"similarity"`
	Score      float64         `json:"score"`
}

type SearchRequest struct {
	Query     string  `json:"query"`
	RiskType  string  `json:"riskType,omitempty"`
	TopK      int     `json:"topK,omitempty"`
	Threshold float64 `json:"threshold,omitempty"`
}
