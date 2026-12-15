import argparse
import os
import random
from datetime import datetime, timedelta, timezone
import pandas as pd

# Semilla fija para garantizar reproducibilidad total
SEED = 42
random.seed(SEED)

# Catálogos alineados con el documento de Ciberseguridad
NORMAL_COUNTRIES = ["Colombia", "Perú", "Argentina", "Chile", "México"]
ATTACK_COUNTRIES = ["Rusia", "Japón", "China", "Corea del Norte", "Alemania"]
NORMAL_RESOURCES = ["dashboard", "cloud-storage", "billing-service", "user-profile", "reports-api"]
CRITICAL_RESOURCE = "admin-panel"
NORMAL_ACTIONS = ["LOGIN", "READ", "WRITE"]


def random_ip(prefix: str = "190") -> str:
    return f"{prefix}.{random.randint(10, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"


def format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def generate_data(total_events: int = 2000):
    events = []
    ground_truth = []

    base_date = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)

    # Usuarios regulares (user-101 al user-180) con país e IP fijos
    regular_users = {}
    for i in range(101, 181):
        uid = f"user-{i}"
        regular_users[uid] = {
            "location": random.choice(NORMAL_COUNTRIES),
            "ip": random_ip("190"),
        }

    # Escenario 1: Fuerza Bruta (>= 5 LOGIN FAILED en <= 300s) -> 15 casos
    for i in range(15):
        uid = f"user-{random.randint(101, 140)}"
        attacker_ip = random_ip("45")
        attacker_loc = random.choice(ATTACK_COUNTRIES)
        start_time = base_date + timedelta(
            days=random.randint(0, 12),
            hours=random.randint(7, 22),
            minutes=random.randint(0, 50),
        )
        attempts = random.randint(5, 8)
        for attempt in range(attempts):
            ev_time = start_time + timedelta(seconds=attempt * 20)
            ev_temp_id = f"tmp-bf-{i}-{attempt}"
            events.append({
                "_temp_id": ev_temp_id,
                "userId": uid,
                "timestamp": ev_time,
                "sourceIp": attacker_ip,
                "location": attacker_loc,
                "resource": CRITICAL_RESOURCE,
                "action": "LOGIN",
                "status": "FAILED",
            })
            if attempt == 4:
                ground_truth.append({
                    "_temp_id": ev_temp_id,
                    "userId": uid,
                    "expectedScenario": "BRUTE_FORCE",
                    "expectedSeverity": "HIGH",
                    "description": "5to intento fallido consecutivo en menos de 5 minutos",
                })

    # Escenario 2: Viaje Imposible (2 LOGIN SUCCESS en distintos países en < 7200s) -> 15 casos
    for i in range(15):
        uid = f"user-{random.randint(201, 230)}"
        loc_1 = random.choice(NORMAL_COUNTRIES)
        loc_2 = random.choice(ATTACK_COUNTRIES)
        t1 = base_date + timedelta(
            days=random.randint(0, 12),
            hours=random.randint(8, 20),
            minutes=random.randint(0, 45),
        )
        t2 = t1 + timedelta(minutes=random.randint(15, 90))

        events.append({
            "_temp_id": f"tmp-it-1-{i}",
            "userId": uid,
            "timestamp": t1,
            "sourceIp": random_ip("181"),
            "location": loc_1,
            "resource": "cloud-storage",
            "action": "LOGIN",
            "status": "SUCCESS",
        })
        ev2_id = f"tmp-it-2-{i}"
        events.append({
            "_temp_id": ev2_id,
            "userId": uid,
            "timestamp": t2,
            "sourceIp": random_ip("103"),
            "location": loc_2,
            "resource": "cloud-storage",
            "action": "LOGIN",
            "status": "SUCCESS",
        })
        ground_truth.append({
            "_temp_id": ev2_id,
            "userId": uid,
            "expectedScenario": "IMPOSSIBLE_TRAVEL",
            "expectedSeverity": "HIGH",
            "description": f"Login exitoso desde {loc_1} y luego {loc_2} en menos de 2 horas",
        })

    # Escenario 3: Horario Inusual (LOGIN SUCCESS entre 00:00 y 05:59 UTC) -> 20 casos
    for i in range(20):
        uid = f"user-{random.randint(301, 330)}"
        ev_time = datetime(
            2026, 12, random.randint(1, 13),
            random.randint(0, 5), random.randint(0, 59), random.randint(0, 59),
            tzinfo=timezone.utc
        )
        ev_id = f"tmp-uh-{i}"
        events.append({
            "_temp_id": ev_id,
            "userId": uid,
            "timestamp": ev_time,
            "sourceIp": random_ip("190"),
            "location": random.choice(NORMAL_COUNTRIES),
            "resource": random.choice(NORMAL_RESOURCES),
            "action": "LOGIN",
            "status": "SUCCESS",
        })
        ground_truth.append({
            "_temp_id": ev_id,
            "userId": uid,
            "expectedScenario": "UNUSUAL_HOURS",
            "expectedSeverity": "MEDIUM",
            "description": "Autenticación exitosa en franja restringida (00:00-05:59 UTC)",
        })

    # Escenario 4: Uso Anómalo de Credenciales (>= 3 IPs distintas en 24h + admin-panel) -> 15 casos
    for i in range(15):
        uid = f"user-{random.randint(401, 430)}"
        loc = random.choice(NORMAL_COUNTRIES)
        day_start = base_date + timedelta(days=random.randint(0, 12), hours=9)

        for ip_idx in range(3):
            ev_time = day_start + timedelta(hours=ip_idx * 2)
            ev_id = f"tmp-ac-{i}-{ip_idx}"
            is_third = (ip_idx == 2)
            events.append({
                "_temp_id": ev_id,
                "userId": uid,
                "timestamp": ev_time,
                "sourceIp": random_ip(str(170 + ip_idx)),
                "location": loc,
                "resource": CRITICAL_RESOURCE if is_third else "dashboard",
                "action": "READ" if is_third else "LOGIN",
                "status": "SUCCESS",
            })
            if is_third:
                ground_truth.append({
                    "_temp_id": ev_id,
                    "userId": uid,
                    "expectedScenario": "ANOMALOUS_CREDENTIALS",
                    "expectedSeverity": "HIGH",
                    "description": "3ra IP distinta en 24h y acceso sin historial a admin-panel",
                })

    # ---------------------------------------------------------
    # 2. CASOS BORDE (EDGE CASES - NO DEBEN DISPARAR ALERTA)
    # ---------------------------------------------------------

    # Caso borde A: 4 intentos fallidos en < 5 min (el umbral es 5 -> 0 alertas)
    for i in range(10):
        uid = f"user-{random.randint(141, 160)}"
        profile = regular_users[uid]
        t_start = base_date + timedelta(days=random.randint(0, 12), hours=11)
        for attempt in range(4):
            events.append({
                "_temp_id": None,
                "userId": uid,
                "timestamp": t_start + timedelta(seconds=attempt * 30),
                "sourceIp": profile["ip"],
                "location": profile["location"],
                "resource": "dashboard",
                "action": "LOGIN",
                "status": "FAILED",
            })

    # Caso borde B: Cambio de país con 4 horas de diferencia (el umbral es < 2h -> 0 alertas)
    for i in range(10):
        uid = f"user-{random.randint(161, 180)}"
        t1 = base_date + timedelta(days=random.randint(0, 12), hours=8)
        t2 = t1 + timedelta(hours=4)
        events.append({
            "_temp_id": None,
            "userId": uid,
            "timestamp": t1,
            "sourceIp": random_ip("190"),
            "location": "Colombia",
            "resource": "dashboard",
            "action": "LOGIN",
            "status": "SUCCESS",
        })
        events.append({
            "_temp_id": None,
            "userId": uid,
            "timestamp": t2,
            "sourceIp": random_ip("191"),
            "location": "Chile",
            "resource": "dashboard",
            "action": "LOGIN",
            "status": "SUCCESS",
        })

    # ---------------------------------------------------------
    # 3. TRÁFICO LEGÍTIMO DE RELLENO HASTA COMPLETAR total_events
    # ---------------------------------------------------------
        # Tráfico legítimo de relleno hasta completar total_events
    remaining = max(0, total_events - len(events))
    for _ in range(remaining):
        uid = random.choice(list(regular_users.keys()))
        profile = regular_users[uid]
        # Horario operativo normal: entre 06:00 y 23:59 UTC
        ev_time = datetime(
            2026, 12, random.randint(1, 13),
            random.randint(6, 23), random.randint(0, 59), random.randint(0, 59),
            tzinfo=timezone.utc
        )
        events.append({
            "_temp_id": None,
            "userId": uid,
            "timestamp": ev_time,
            "sourceIp": profile["ip"],
            "location": profile["location"],
            "resource": random.choice(NORMAL_RESOURCES),
            "action": random.choice(NORMAL_ACTIONS),
            "status": "SUCCESS",
        })

    # Ordenamiento cronológico y asignación de eventId secuencial
    df_events = pd.DataFrame(events)
    df_events = df_events.sort_values(by="timestamp").reset_index(drop=True)
    df_events["eventId"] = [f"evt-{idx + 1:04d}" for idx in range(len(df_events))]
    df_events["timestamp"] = df_events["timestamp"].apply(format_iso_utc)

    # Vincular el eventId definitivo con las alertas de ground_truth
    id_map = df_events.dropna(subset=["_temp_id"]).set_index("_temp_id")["eventId"].to_dict()
    df_gt = pd.DataFrame(ground_truth)
    df_gt["eventId"] = df_gt["_temp_id"].map(id_map)

    df_gt = df_gt.sort_values(by="eventId").reset_index(drop=True)
    df_gt = df_gt[["eventId", "userId", "expectedScenario", "expectedSeverity", "description"]]

    # Filtrar estrictamente los 8 campos del contrato
    contract_cols = ["eventId", "userId", "timestamp", "sourceIp", "location", "resource", "action", "status"]
    df_events_clean = df_events[contract_cols]

    # Exportar archivos oficiales JSON y respaldos locales CSV
    os.makedirs("data/output", exist_ok=True)
    os.makedirs("data/raw_csv", exist_ok=True)

    df_events_clean.to_json("data/output/dataset_events.json", orient="records", indent=2, force_ascii=False)
    df_gt.to_json("data/output/ground_truth.json", orient="records", indent=2, force_ascii=False)

    df_events_clean.to_csv("data/raw_csv/dataset_events.csv", index=False)
    df_gt.to_csv("data/raw_csv/ground_truth.csv", index=False)

    print(f"Generación completada con éxito (Seed={SEED}):")
    print(f" - Total de eventos en dataset_events.json: {len(df_events_clean)}")
    print(f" - Total de alertas esperadas en ground_truth.json: {len(df_gt)}")
    print("\nDistribución de escenarios en Ground Truth:")
    print(df_gt["expectedScenario"].value_counts().to_string())

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generador de dataset sintético para SecureAccess Monitor")
    parser.add_argument("--rows", type=int, default=2000, help="Cantidad total de eventos a generar (default: 2000)")
    args = parser.parse_args()
    generate_data(total_events=args.rows)
