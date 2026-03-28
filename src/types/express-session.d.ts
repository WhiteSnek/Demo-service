import "express-session";

declare module "express-session" {
  interface SessionData {
    oauthState?: string;
    userId?: string;
    accessToken?: string;
    clientToken?: string;
  }
}
