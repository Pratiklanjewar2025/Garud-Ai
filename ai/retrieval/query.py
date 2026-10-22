"""Cybersecurity RAG search and tenant-isolated document retrieval."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from uuid import UUID

from ai.retrieval.index import get_embedding

logger = logging.getLogger(__name__)


def search_rag_documents(
    conn: Any,
    query_text: str,
    case_id: Optional[UUID] = None,
    doc_types: Optional[List[str]] = None,
    limit: int = 5,
    min_score: float = 0.15,
) -> List[Dict[str, Any]]:
    """Search cybersecurity knowledge base and case evidence using pgvector cosine distance.

    Enforces strict access control: returns global reference documents (case_id IS NULL)
    plus documents scoped to the authorized case_id. Never returns other tenants' documents.
    """
    if not query_text.strip():
        return []

    query_embedding = get_embedding(query_text)
    vec_str = "[" + ",".join(str(x) for x in query_embedding) + "]"

    query_sql = """
        SELECT
            id,
            case_id,
            run_id,
            doc_type,
            title,
            content,
            metadata,
            ROUND((1 - (embedding <=> %s::vector))::numeric, 4) AS relevance_score
        FROM rag_documents
        WHERE (case_id IS NULL OR case_id = %s)
    """
    params: List[Any] = [vec_str, case_id]

    if doc_types and len(doc_types) > 0:
        query_sql += " AND doc_type = ANY(%s)"
        params.append(doc_types)

    query_sql += " ORDER BY embedding <=> %s::vector LIMIT %s;"
    params.extend([vec_str, limit])

    rows = conn.execute(query_sql, params).fetchall()

    results: List[Dict[str, Any]] = []
    for r in rows:
        score = float(r["relevance_score"])
        if score >= min_score:
            snippet = r["content"][:240] + ("…" if len(r["content"]) > 240 else "")
            results.append({
                "doc_id": str(r["id"]),
                "doc_type": r["doc_type"],
                "title": r["title"],
                "content": r["content"],
                "snippet": snippet,
                "relevance_score": score,
                "metadata": dict(r["metadata"]) if r["metadata"] else {},
                "case_id": str(r["case_id"]) if r["case_id"] else None,
            })

    return results

