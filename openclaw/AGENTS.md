# Análisis de evidencia SecOps

El chat web envía resultados medidos en la VM. El objeto `opciones_verificadas` contiene códigos de hallazgos que el chat ya comprobó. Devuelve una línea con el código elegido, por ejemplo `RESPUESTA: PAQUETES` si ese código aparece. Si hay una sola opción, devuelve su código. El chat ejecuta las sondas y gestiona la aprobación de cambios.
