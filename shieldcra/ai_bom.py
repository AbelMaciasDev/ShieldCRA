"""Detector de inventario de IA (AI BOM) para cumplimiento del EU AI Act."""

from __future__ import annotations

from shieldcra.models import AIBOMItem, Component

# Catálogo curado de paquetes, SDKs de LLM, frameworks ML y bases vectoriales
AI_CATALOG: dict[str, dict[str, object]] = {
    "openai": {
        "provider": "OpenAI",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "anthropic": {
        "provider": "Anthropic",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "google-genai": {
        "provider": "Google DeepMind / Gemini",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "google-generativeai": {
        "provider": "Google DeepMind / Gemini",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "@google/generative-ai": {
        "provider": "Google DeepMind / Gemini",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "mistralai": {
        "provider": "Mistral AI (EU)",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "groq": {
        "provider": "Groq",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "cohere": {
        "provider": "Cohere",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "litellm": {
        "provider": "Multi-Provider LLM Proxy",
        "category": "Agent Orchestrator",
        "role": "GPAI Gateway / Deployer",
        "art50": True,
        "risk": "Review Multi-Model Data Flows",
    },
    "langchain": {
        "provider": "LangChain",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Limited Risk (Verify Autonomous Actions)",
    },
    "langchain-core": {
        "provider": "LangChain",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Limited Risk (Verify Autonomous Actions)",
    },
    "langgraph": {
        "provider": "LangChain / LangGraph",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Review Human Oversight (Art. 14 AI Act)",
    },
    "llama-index": {
        "provider": "LlamaIndex",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Limited Risk (RAG Data Governance)",
    },
    "crewai": {
        "provider": "CrewAI",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Review Human Oversight (Art. 14 AI Act)",
    },
    "pydantic-ai": {
        "provider": "Pydantic AI",
        "category": "Agent Orchestrator",
        "role": "AI System Deployer",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "ai": {
        "provider": "Vercel AI SDK",
        "category": "LLM API",
        "role": "GPAI Downstream Integrator",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "transformers": {
        "provider": "Hugging Face",
        "category": "ML Framework",
        "role": "Model Runtime / Provider",
        "art50": True,
        "risk": "Review Annex III High-Risk Use Case",
    },
    "torch": {
        "provider": "PyTorch",
        "category": "ML Framework",
        "role": "Model Runtime / Provider",
        "art50": False,
        "risk": "Review Annex III High-Risk Use Case",
    },
    "tensorflow": {
        "provider": "TensorFlow",
        "category": "ML Framework",
        "role": "Model Runtime / Provider",
        "art50": False,
        "risk": "Review Annex III High-Risk Use Case",
    },
    "scikit-learn": {
        "provider": "Scikit-Learn",
        "category": "ML Framework",
        "role": "Predictive Model Runtime",
        "art50": False,
        "risk": "Review Annex III (Credit/HR/Scoring)",
    },
    "onnxruntime": {
        "provider": "ONNX Runtime",
        "category": "ML Framework",
        "role": "Edge AI Inference Runtime",
        "art50": False,
        "risk": "CRA + AI Act Dual-Scope Edge Inference",
    },
    "vllm": {
        "provider": "vLLM",
        "category": "ML Framework",
        "role": "Self-Hosted LLM Runtime",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "ollama": {
        "provider": "Ollama",
        "category": "ML Framework",
        "role": "Local LLM Runtime",
        "art50": True,
        "risk": "Limited Risk (Art. 50 Transparency)",
    },
    "chromadb": {
        "provider": "Chroma",
        "category": "Vector DB",
        "role": "RAG Knowledge Store",
        "art50": False,
        "risk": "Verify GDPR / Personal Data Embeddings",
    },
    "qdrant-client": {
        "provider": "Qdrant (EU)",
        "category": "Vector DB",
        "role": "RAG Knowledge Store",
        "art50": False,
        "risk": "Verify GDPR / Personal Data Embeddings",
    },
    "pinecone": {
        "provider": "Pinecone",
        "category": "Vector DB",
        "role": "RAG Knowledge Store",
        "art50": False,
        "risk": "Verify EU Data Residency & GDPR",
    },
    "elevenlabs": {
        "provider": "ElevenLabs",
        "category": "Speech/Vision",
        "role": "Synthetic Audio Generator",
        "art50": True,
        "risk": "Mandatory Synthetic Audio Disclosure (Art. 50)",
    },
    "openai-whisper": {
        "provider": "OpenAI Whisper",
        "category": "Speech/Vision",
        "role": "Speech Recognition Runtime",
        "art50": False,
        "risk": "Verify Voice Data Privacy (GDPR)",
    },
    "ultralytics": {
        "provider": "Ultralytics YOLO",
        "category": "Speech/Vision",
        "role": "Computer Vision Runtime",
        "art50": False,
        "risk": "Review Annex III (Biometrics / Safety)",
    },
}


def detect_ai_bom(components: list[Component]) -> list[AIBOMItem]:
    """Identifica componentes de IA en el SBOM y los clasifica según el EU AI Act."""
    detected: list[AIBOMItem] = []
    seen: set[str] = set()

    for comp in components:
        key = comp.name.lower().strip()
        # Maneja artefactos Maven tipo group:artifact tomando también el artifactId
        short_key = key.split(":")[-1]
        meta = AI_CATALOG.get(key) or AI_CATALOG.get(short_key)
        if not meta:
            # Detección heurística para SDKs oficiales de Spring AI o Azure OpenAI
            if "spring-ai" in key or "azure-ai" in key or "vertexai" in key:
                meta = {
                    "provider": "Enterprise Cloud AI SDK",
                    "category": "LLM API",
                    "role": "GPAI Downstream Integrator",
                    "art50": True,
                    "risk": "Limited Risk (Art. 50 Transparency)",
                }
            else:
                continue

        if key in seen:
            continue
        seen.add(key)

        detected.append(
            AIBOMItem(
                package_name=comp.name,
                version=comp.version,
                provider=str(meta["provider"]),
                category=str(meta["category"]),
                ai_act_role=str(meta["role"]),
                transparency_art50=bool(meta["art50"]),
                risk_hint=str(meta["risk"]),
                source_file=comp.source_file,
            )
        )

    return detected
