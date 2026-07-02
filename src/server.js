const { createApp } = require("./app");

const PORT = process.env.PORT || 3000;
const { app } = createApp();

if (require.main === module) {
  app.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`Capstone cryptography security API listening on port ${PORT}`);
  });
}

module.exports = app;
