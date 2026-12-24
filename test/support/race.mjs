import { parentPort, workerData } from "node:worker_threads";
import { StrictTarget } from "@handrail/access/target";
const [file, key, ...args] = workerData;
const db = new StrictTarget(file, key);
try {
  db.consume(...args);
  parentPort.postMessage(true);
} catch {
  parentPort.postMessage(false);
} finally {
  db.close();
}
