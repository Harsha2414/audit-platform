import { exec } from "child_process";
import jwt from "jsonwebtoken";
export async function handler(req: any, res: any, db: any, supabase: any) {
  exec(`convert ${req.body.file} out.png`);
  await db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
  await db.query("SELECT * FROM users WHERE id = " + req.query.id);
  const r = await fetch(req.body.url);
  res.redirect(req.query.next);
  const claims = jwt.decode(req.headers.token);
  const resetToken = Math.random().toString(36);
  await supabase.from("t").select().or(`name.eq.${req.query.q}`);
  const h = require("crypto").createHash("md5");
}
