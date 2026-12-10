"""FastAPI application entrypoint for LLM-Shield."""

from fastapi import FastAPI

from llm_shield import __version__


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    application = FastAPI(
        title="LLM-Shield",
        version=__version__,
        description="Open-source LLM firewall, reversible PII masker, and Red-Teaming suite.",
    )

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return application


app = create_app()
