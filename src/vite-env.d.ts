/// <reference types="vite/client" />

export interface CriblUser {
  id: string;
  username: string;
  email?: string;
  firstName?: string;
  lastName?: string;
  initials?: string;
}

declare global {
  interface Window {
    readonly CRIBL_API_URL?: string;
    readonly CRIBL_BASE_PATH?: string;
    readonly getCriblUser?: () => Promise<CriblUser>;
  }
}
