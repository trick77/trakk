import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";
import { beforeEach } from "vitest";
import { forgetKept } from "../hooks";

// A wait ends on its event; the limit is only for one that never comes.
configure({ asyncUtilTimeout: 30_000 });

// jsdom has no layout: scrolling is a no-op there, not an error.
window.scrollTo = () => {};
Element.prototype.scrollIntoView = function () {};

// Each test's server answers anew: no answer kept from the one before. The
// kept answers' clock stands still, so none expires on a slow run.
beforeEach(() => forgetKept(() => 0));
