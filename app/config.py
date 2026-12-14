from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg2://labuser:labpass@db:5432/labdb"
    student_id: str = "changeme"
    secret_flag_path: str = "/data/secret.flag"
    vulnerable_storage_dir: str = "/app/storage/vulnerable"
    fixed_storage_dir: str = "/app/storage/fixed"
    admin_api_key: str = "change-me-admin-key"
    max_upload_bytes: int = 5 * 1024 * 1024     # 5 MiB
    max_image_pixels: int = 20_000_000          # decompression-bomb guard
    max_image_side: int = 4096


settings = Settings()
