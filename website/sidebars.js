/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
module.exports = {
  tutorialSidebar: [
    {
      type: "category",
      label: "Product specification",
      collapsed: false,
      items: [
        "product/review",
        "product/concepts",
        "product/personas",
        "product/context",
        "product/journeys",
        "product/stories",
        "product/requirements",
        "product/metrics",
        {
          type: "category",
          label: "Data and evidence",
          collapsed: false,
          items: [
            "product/schema",
            "product/pipeline",
            "product/data-gaps",
            "product/upstream",
          ],
        },
        "product/decision",
      ],
    },
    "home",
    "oss-risk",
    "data-pipeline",
    "adr-0001-immutable-artifact-publication",
    "runbook",
    "spec",
    "CUSTOMIZATION_GUIDE",
  ],
};
