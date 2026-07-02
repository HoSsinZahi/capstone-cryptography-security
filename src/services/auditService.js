const { AUDIT_EVENTS } = require("../config/constants");

function createAuditService(store) {
  function log(type, details) {
    const event = {
      id: `${type}_${store.auditEvents.length + 1}`,
      type,
      details: details || {},
      createdAt: new Date().toISOString()
    };

    store.auditEvents.push(event);
    return event;
  }

  function list() {
    return store.auditEvents.slice();
  }

  function count() {
    return store.auditEvents.length;
  }

  return {
    log,
    list,
    count,
    events: AUDIT_EVENTS
  };
}

module.exports = {
  createAuditService
};
