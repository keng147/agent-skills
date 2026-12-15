// Synthetic Express handler demonstrating unsafe full request logging (RUPII006)
export function submitLead(req, res) {
  console.log("Incoming lead:", req.body);
  const formData = req.body;
  logger.info(JSON.stringify(formData));
  res.json({ ok: true });
}
