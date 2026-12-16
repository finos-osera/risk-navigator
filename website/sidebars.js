/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
module.exports = {
  tutorialSidebar: [
    {
      type: "category",
      label: "Product specification",
      collapsed: false,
      items: [
        "product/review",
        "product/personas",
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
        {
          type: "category",
          label: "Design concepts",
          collapsed: false,
          items: ["product/concepts", "product/decision"],
        },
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
