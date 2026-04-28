from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    api_host: str = Field("0.0.0.0")
    api_port: int = Field(8081)
    db_url: str = Field("sqlite:///./pyapp/data/app.db")
    detection_db_path: str = Field("./data/threat_detection.db")
    input_dir: str = Field("./data/input")
    input_processed_dir: str = Field("./data/input/processed")
    input_failed_dir: str = Field("./data/input/failed")
    llm_endpoint: str = Field("http://localhost:11434")
    llm_model: str = Field("llama3.1:latest")
    embedding_model: str = Field("nomic-embed-text:latest")
    embedding_timeout_s: float = Field(1.5)
    llm_timeout_s: int = Field(15)
    llm_max_ratio: float = Field(0.01)
    llm_trigger_score: float = Field(0.72)
    recent_window_seconds: int = Field(300)
    pattern_cache_size: int = Field(10000)
    vector_backend: str = Field("local")
    vector_index_path: str = Field("./pyapp/data/patterns.index")
    vector_metadata_path: str = Field("./pyapp/data/patterns.json")
    reviewed_log_index_path: str = Field("./pyapp/data/reviewed_log_memory.index")
    reviewed_log_metadata_path: str = Field("./pyapp/data/reviewed_log_memory.json")
    incident_episode_index_path: str = Field("./pyapp/data/incident_episode_memory.index")
    incident_episode_metadata_path: str = Field("./pyapp/data/incident_episode_memory.json")
    vector_similarity_threshold: float = Field(0.82)
    llm_fewshot_path: str = Field("./pyapp/data/llm_fewshot_model.json")
    frontend_dist_path: str = Field("./pyapp/frontend-app/dist")
    frontend_legacy_path: str = Field("./pyapp/frontend")

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()
