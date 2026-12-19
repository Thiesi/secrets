// Loaded on every signed-in page. A module of its own, so device.js is only ever loaded under one address.
import { thisDevice } from "./device.js";

thisDevice().catch(() => { /* no connection or signed out: the next page tries again */ });
