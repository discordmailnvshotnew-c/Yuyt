import { Router, type IRouter } from "express";
import healthRouter from "./health";
import scannerRouter from "./scanner";
import attackRouter from "./attack";

const router: IRouter = Router();

router.use(healthRouter);
router.use(scannerRouter);
router.use(attackRouter);

export default router;
