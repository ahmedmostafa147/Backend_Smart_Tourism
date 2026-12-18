# 🧭 Smart Tourism — Backend API

> The REST API behind the Smart Tourism app: accounts, Google sign-in, search, trip plans, favourites and place discovery across 14 Arab countries.

## Features
- Register, login, JWT auth, change / reset password (reset code sent by email)
- Google OAuth sign-in
- Search places, with recent searches
- Create trip plans and keep a plan history
- Favourites and an interests survey
- Discover places, restaurants and hotels

## Endpoints
| Area | Routes |
|---|---|
| Auth | `POST /register` · `POST /login` · `POST /logout` · `PUT /change_password` · `PUT /reset_password` · `GET /auth/google` |
| Account | `PUT /update` · `DELETE /delete` |
| Search | `POST /search` · `GET /recent_searches` |
| Plans | `POST /create_plan` · `GET /history plans` |
| Favourites | `POST /favorites/` · `DELETE /favorites/{name}` |
| Survey | `POST /survey/` |
| Discover | `GET /discover_places/` · `GET /discover_restaurants/` · `GET /discover_hotels/` |

## Tech
Python · FastAPI · SQLAlchemy (SQL Server) · JWT · Google OAuth · Docker

## Run it
```bash
cp .env.example .env   # fill in your values
pip install -r requirements.txt
uvicorn main:app --reload
```

### The full project
| Part | Repo |
|---|---|
| Mobile app | [smart_tourism](https://github.com/ahmedmostafa147/smart_tourism) |
| Backend API | this repo |
| Trip-plan model | [Model-Smart-Tourism](https://github.com/ahmedmostafa147/Model-Smart-Tourism) |
| "You may like" model | [model_my_like](https://github.com/ahmedmostafa147/model_my_like) |
| Dataset | [A_data_set_for_14_Arab_countries…](https://github.com/ahmedmostafa147/A_data_set_for_14_Arab_countries_that_includes_restaurants_hotels_places) |

---
Built by [Ahmed Mostafa](https://github.com/ahmedmostafa147)
