// FIXTURE (safe look-alike): admin route that really checks the session and role.
import { db } from "../../../../lib/db";
import { getServerSession } from "next-auth";

export async function GET() {
  const session = await getServerSession();
  if (!session || session.user.role !== "admin") return new Response("Forbidden", { status: 403 });
  const count = await db.from("users").select("id", { count: "exact" });
  return Response.json({ users: count });
}
