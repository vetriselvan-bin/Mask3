/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Optional, NON-secret. Base URL of the API. Defaults to same-origin (/api via the Vite proxy). */
  readonly VITE_API_BASE_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
