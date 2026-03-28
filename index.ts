import express, { Request, Response, NextFunction } from "express";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import session from "express-session";
import crypto from "crypto";
import axios from "axios";
import jwt from "jsonwebtoken";
import jwksClient from "jwks-rsa";
dotenv.config();
const client = jwksClient({
  jwksUri: `${process.env.IDP_URL}/oauth/.well-known/jwks.json`,
});

function getKey(header: any, callback: any) {
  client.getSigningKey(header.kid, (err, key) => {
    const signingKey = key?.getPublicKey();
    callback(err, signingKey);
  });
}

const app = express();

app.use(
  session({
    name: "demo_service_session",
    secret: process.env.SESSION_SECRET as string,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true
    },
  })
);

app.use(cookieParser());

app.get("/login", (req: Request, res: Response) => {
  const idpUrl = process.env.IDP_URL as string;
  const clientId = process.env.CLIENT_ID as string;
  const redirectUri = "http://localhost:4000/callback";

  const state = crypto.randomBytes(4).toString("hex");
  req.session.oauthState = state;

  const authUrl =
    `${idpUrl}/oauth/authorize` +
    `?grant_type=authorization_code` +
    `&response_type=code` +
    `&client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&state=${state}` +
    `&scope=openid profile email`;
  res.redirect(authUrl);
});

app.get("/client", async (req: Request, res: Response) => {
  const data = {
    grant_type: "client_credentials",
    redirect_uri: "http://localhost:4000/callback",
    client_id: process.env.CLIENT_ID,
    client_secret: process.env.CLIENT_SECRET,
  };

  const response = await axios.post(process.env.IDP_URL + "/oauth/token", data);
  const idpUrl = process.env.IDP_URL as string;
  const { client_token } = response.data;
  const decoded = await new Promise<any>((resolve, reject) => {
    jwt.verify(
      client_token,
      getKey,
      {
        audience: process.env.CLIENT_ID,
        issuer: idpUrl,
      },
      (err, decoded) => {
        if (err) return reject(err);
        resolve(decoded);
      }
    );
  });
  console.log(decoded)
  req.session.clientToken = client_token;
  return res
    .status(200)
    .json({ message: "Client credentials fetched successfully",token: client_token, data: decoded });
});

app.get("/callback", async (req: Request, res: Response) => {
  const { code, state, grant_type } = req.query;
  if (state !== req.session.oauthState) {
    return res.status(400).send("Invalid state parameter");
  }
  delete req.session.oauthState;

  const data = {
    grant_type,
    code: code,
    redirect_uri: "http://localhost:4000/callback",
    client_id: process.env.CLIENT_ID,
    client_secret: process.env.CLIENT_SECRET,
  };

  const response = await axios.post(process.env.IDP_URL + "/oauth/token", data);
  const idpUrl = process.env.IDP_URL as string;
  const { access_token } = response.data;
  const decoded = await new Promise<any>((resolve, reject) => {
    jwt.verify(
      access_token,
      getKey,
      {
        audience: process.env.CLIENT_ID,
        issuer: idpUrl,
      },
      (err, decoded) => {
        if (err) return reject(err);
        resolve(decoded);
      }
    );
  });
  console.log(decoded)
  req.session.userId = decoded.sub;
  req.session.accessToken = access_token;
  return res
    .status(200)
    .json({ message: "Login successful", userId: req.session.userId, data: decoded });
});

app.get("/user", async (req: Request, res: Response) => {
  if (!req.session.userId) {
    return res.status(401).json({ message: "Unauthorized" });
  }
  const idpUrl = process.env.IDP_URL as string;
  const userInfo = await axios.get(`${idpUrl}/oauth/userinfo`, {
    headers: {
      Authorization: `Bearer ${req.session.accessToken}`,
    },
  });
  return res
    .status(200)
    .json({ userId: req.session.userId, userInfo: userInfo.data.data });
});

app.get("/", (req: Request, res: Response) => {
  res.json({ message: "Welcome! Go to /user to see your info." });
});

app.post("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.redirect("/");
  });
});




const PORT = 4000;
app.listen(PORT, () => {
  console.log(`Demo service running on http://localhost:${PORT}`);
});
