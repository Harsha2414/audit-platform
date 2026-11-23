import subprocess, pickle, yaml
def f(cur, uid, data):
    cur.execute(f"SELECT * FROM u WHERE id = {uid}")
    cur.execute("SELECT * FROM u WHERE id = %s", (uid,))
    subprocess.run("ls " + uid, shell=True)
    pickle.loads(data); yaml.load(data)
    eval(data)
app.run(debug=True)
