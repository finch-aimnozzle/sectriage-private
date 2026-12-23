// Live Terminal 3 sandbox check: authenticate and print our did:t3n.
// Usage: T3N_API_KEY=0x... npm run t3:whoami
import { connectT3 } from "./terminal3.js";

const { did } = await connectT3();
console.log(`authenticated on Terminal 3 sandbox as ${did}`);
