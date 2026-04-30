from fastapi import APIRouter, Header, HTTPException
import sqlite3
from src.auth.service import decode_token

router = APIRouter()


@router.delete("/puntuacion/{score_id}")
def eliminar_puntuacion(score_id: int, authorization: str = Header(None)):

    if not authorization:
        raise HTTPException(401, "Token requerido")

    try:
        payload = decode_token(authorization)
    except:
        raise HTTPException(401, "Token inválido")

    # ✅ RBAC
    if payload.get("role") not in ["ADMIN", "MODERADOR"]:
        raise HTTPException(
            status_code=403,
            detail="No tienes permisos para realizar esta acción"
        )

    conn = sqlite3.connect("game.db")

    # ✅ Soft delete (auditoría)
    result = conn.execute(
        """
        UPDATE puntuaciones
        SET estado='invalidada'
        WHERE id=?
        """,
        (score_id,)
    )

    conn.commit()

    # Validar si existía
    if result.rowcount == 0:
        conn.close()
        raise HTTPException(404, "Puntuación no encontrada")

    conn.close()

    return {
        "mensaje": f"Puntuación {score_id} invalidada correctamente"
    }


@router.get("/jugador/{player_id}/historial")
def historial(player_id: int, authorization: str = Header(None)):

    if not authorization:
        raise HTTPException(401, "Token requerido")

    try:
        payload = decode_token(authorization)
    except:
        raise HTTPException(401, "Token inválido")

    # ✅ Prevención IDOR
    # Solo puede ver su propio historial
    # excepto ADMIN y MODERADOR

    user_role = payload.get("role")
    jwt_player_id = payload.get("player_id")

    if (
        user_role not in ["ADMIN", "MODERADOR"]
        and jwt_player_id != player_id
    ):
        raise HTTPException(
            status_code=403,
            detail="No autorizado para ver este historial"
        )

    conn = sqlite3.connect("game.db")

    rows = conn.execute(
        """
        SELECT score, level_reached, created_at
        FROM puntuaciones
        WHERE jugador_id=?
        AND estado='valida'
        """,
        (player_id,)
    ).fetchall()

    conn.close()

    return {
        "historial": rows
    }
