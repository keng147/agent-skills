// Sample Robokassa / SBP handlers with SuccessURL fulfillment vulnerability

function handleRobokassaSuccessURL(req, res) {
  const { OutSum, InvId } = req.query;
  // Bug: activating subscription on client-side SuccessURL
  activate_subscription(InvId, OutSum);
  res.send("Payment successful");
}

function handleRobokassaResultURL(req, res) {
  const { OutSum, InvId } = req.body;
  // Bug: ResultURL does not verify SignatureValue
  console.log("Robokassa result received", OutSum, InvId);
  res.send(`OK${InvId}`);
}

function activate_subscription(invId, amount) {
  console.log("Activated", invId, amount);
}

module.exports = { handleRobokassaSuccessURL, handleRobokassaResultURL };
