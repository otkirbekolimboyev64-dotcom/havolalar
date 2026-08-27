# 2-KUN: TO-DO LIST (CLI)

import json
import os

TODO_FILE = "todos.json"


def load_todos():
    if os.path.exists(TODO_FILE):
        with open(TODO_FILE, 'r') as f:
            return json.load(f)
    return []


def save_todos(todos):
    with open(TODO_FILE, 'w') as f:
        json.dump(todos, f, indent=2)


def show_todos(todos):
    if not todos:
        print("\n📋 Hali vazifa yo'q!")
        return

    print("\n📋 VAZIFALAR RO'YXATI:")
    print("-" * 40)
    for i, todo in enumerate(todos, 1):
        status = "✅" if todo['completed'] else "⬜"
        print(f"{i}. {status} {todo['text']}")


def add_todo(todos):
    text = input("Vazifa: ").strip()
    if text:
        todos.append({'text': text, 'completed': False})
        print(f"✅ '{text}' qo'shildi!")
        save_todos(todos)
    else:
        print("❌ Vazifa kiritilmadi!")


def complete_todo(todos):
    show_todos(todos)
    try:
        index = int(input("Bajarilgan vazifa raqami: ")) - 1
        if 0 <= index < len(todos):
            todos[index]['completed'] = True
            print(f"✅ '{todos[index]['text']}' bajarildi!")
            save_todos(todos)
        else:
            print("❌ Noto'g'ri raqam!")
    except ValueError:
        print("❌ Raqam kiriting!")


def delete_todo(todos):
    show_todos(todos)
    try:
        index = int(input("O'chiriladigan vazifa raqami: ")) - 1
        if 0 <= index < len(todos):
            removed = todos.pop(index)
            print(f"✅ '{removed['text']}' o'chirildi!")
            save_todos(todos)
        else:
            print("❌ Noto'g'ri raqam!")
    except ValueError:
        print("❌ Raqam kiriting!")


def main():
    todos = load_todos()

    while True:
        print("\n" + "=" * 40)
        print("📋 TO-DO LIST")
        print("=" * 40)
        print("1. Vazifalarni ko'rish")
        print("2. Vazifa qo'shish")
        print("3. Vazifani bajarilgan deb belgilash")
        print("4. Vazifani o'chirish")
        print("5. Chiqish")
        print("-" * 40)

        choice = input("Tanlang (1-5): ")

        if choice == '1':
            show_todos(todos)
        elif choice == '2':
            add_todo(todos)
        elif choice == '3':
            complete_todo(todos)
        elif choice == '4':
            delete_todo(todos)
        elif choice == '5':
            print("👋 Dastur yakunlandi!")
            break
        else:
            print("❌ Noto'g'ri tanlov!")


if __name__ == "__main__":
    main()