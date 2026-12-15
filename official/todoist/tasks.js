// Todoist as the `tasks` capability. Contract priority 1 is the most urgent, like Todoist's p1.
(() => {
  const item = (t) => ({
    id: t.id,
    title: t.content,
    due: t.dueDate,
    priority: Number(String(t.priority).slice(1)) || undefined,
    done: t.checked === true,
  });
  const p = (n) => (n === 1 ? "p1" : n === 2 ? "p2" : n === 3 ? "p3" : n === 4 ? "p4" : undefined);
  const failed = (r, what) => new Error(r.failures.map((f) => f.error).join("; ") || `task not ${what}`);
  return {
    async find({ query, limit = 20 }, up) {
      const r = await up.findTasks(query ? { searchText: query, limit } : { limit });
      return r.tasks.map(item);
    },
    async create({ title, due, priority, note }, up) {
      const r = await up.addTasks({ tasks: [{ content: title, dueString: due, priority: p(priority), description: note }] });
      if (!r.tasks.length) throw failed(r, "created");
      return item(r.tasks[0]);
    },
    async update({ id, title, due, priority, done }, up) {
      if (title !== undefined || due !== undefined || priority !== undefined) {
        const r = await up.updateTasks({ tasks: [{ id, content: title, dueString: due, priority: p(priority) }] });
        if (!r.tasks.length) throw failed(r, "updated");
      }
      if (done === true) await up.completeTasks({ ids: [id] });
      if (done === false) await up.uncompleteTasks({ ids: [id] });
      // Read it back, so the caller gets the task as it now is.
      return item((await up.fetchObject({ type: "task", id })).object);
    },
  };
})()
