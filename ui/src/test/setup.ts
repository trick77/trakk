import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";

// A wait ends on its event; the limit is only for one that never comes.
configure({ asyncUtilTimeout: 30_000 });

// jsdom has no layout: scrolling is a no-op there, not an error.
window.scrollTo = () => {};
Element.prototype.scrollIntoView = function () {};
