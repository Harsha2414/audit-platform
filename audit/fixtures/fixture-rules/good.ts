export async function ok(db: any, id: string) {
  await db.query("SELECT * FROM users WHERE id = $1", [id]);
  setTimeout(() => {}, 100);
  const x = Math.random() * 10;
}
